/**
 * Unit Tests for History & Results Management Controller (Phase 7.4.4)
 *
 * Verifies:
 * 1. Module exports of pure helper functions and controller class.
 * 2. XSS sanitization (escapeHTML).
 * 3. Numerical, rate, percentage, and timestamp formatters.
 * 4. Pagination math and boundary slices (calculatePaginationSlice).
 * 5. Status badge generation for detection and forecasting subsystems.
 * 6. Global KPI summary parser (parseHistorySummary).
 * 7. Chart.js detection Doughnut data preparation and BENIGN color mapping.
 * 8. Chart.js forecasting timeline data preparation, decision score priority,
 *    uncalibrated tree-vote score candor label, and threshold marker line.
 * 9. HistoryController default state initialization in headless DOM.
 *
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert");

// Minimal mock element for headless testing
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
        getAttribute: () => null,
        focus: () => {}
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

const historyModule = require("../frontend/static/js/history.js");
const {
    escapeHTML,
    formatNumber,
    formatScorePercent,
    formatRatePercent,
    formatTimestamp,
    calculatePaginationSlice,
    getStatusBadgeHTML,
    parseHistorySummary,
    prepareDetectionDoughnutData,
    prepareForecastingTimelineData,
    HistoryController
} = historyModule;

describe("Phase 7.4.4 History Management Frontend Unit Tests", () => {
    beforeEach(() => {
        mockElements = {};
    });

    // =========================================================================
    // 1. Module Exports
    // =========================================================================
    describe("Module Exports", () => {
        test("exports all required pure helper functions and controller class", () => {
            assert.strictEqual(typeof escapeHTML, "function");
            assert.strictEqual(typeof formatNumber, "function");
            assert.strictEqual(typeof formatScorePercent, "function");
            assert.strictEqual(typeof formatRatePercent, "function");
            assert.strictEqual(typeof formatTimestamp, "function");
            assert.strictEqual(typeof calculatePaginationSlice, "function");
            assert.strictEqual(typeof getStatusBadgeHTML, "function");
            assert.strictEqual(typeof parseHistorySummary, "function");
            assert.strictEqual(typeof prepareDetectionDoughnutData, "function");
            assert.strictEqual(typeof prepareForecastingTimelineData, "function");
            assert.strictEqual(typeof HistoryController, "function");
        });
    });

    // =========================================================================
    // 2. HTML Sanitization (XSS Prevention)
    // =========================================================================
    describe("HTML Sanitization (escapeHTML)", () => {
        test("escapes dangerous HTML characters", () => {
            const raw = '<script>alert("XSS & \'attack\'")</script>';
            const escaped = escapeHTML(raw);
            assert.strictEqual(
                escaped,
                "&lt;script&gt;alert(&quot;XSS &amp; &#039;attack&#039;&quot;)&lt;/script&gt;"
            );
            assert.ok(!escaped.includes("<"));
            assert.ok(!escaped.includes(">"));
            assert.ok(!escaped.includes('"'));
            assert.ok(!escaped.includes("'"));
        });

        test("handles null and undefined safely", () => {
            assert.strictEqual(escapeHTML(null), "");
            assert.strictEqual(escapeHTML(undefined), "");
        });

        test("converts non-string inputs safely", () => {
            assert.strictEqual(escapeHTML(12345), "12345");
            assert.strictEqual(escapeHTML(true), "true");
        });
    });

    // =========================================================================
    // 3. Formatters
    // =========================================================================
    describe("Formatters", () => {
        test("formatNumber formats integers with comma separators", () => {
            assert.strictEqual(formatNumber(1000), (1000).toLocaleString());
            assert.strictEqual(formatNumber(1254300), (1254300).toLocaleString());
            assert.strictEqual(formatNumber("50000"), (50000).toLocaleString());
            assert.strictEqual(formatNumber(0), "0");
        });

        test("formatNumber returns placeholder for invalid inputs", () => {
            assert.strictEqual(formatNumber(null), "--");
            assert.strictEqual(formatNumber(undefined), "--");
            assert.strictEqual(formatNumber("invalid"), "--");
            assert.strictEqual(formatNumber(NaN), "--");
        });

        test("formatScorePercent formats float into percentage", () => {
            assert.strictEqual(formatScorePercent(0.12), "12.00%");
            assert.strictEqual(formatScorePercent(0.8543), "85.43%");
            assert.strictEqual(formatScorePercent(0), "0.00%");
            assert.strictEqual(formatScorePercent(1.0), "100.00%");
        });

        test("formatScorePercent returns placeholder for invalid inputs", () => {
            assert.strictEqual(formatScorePercent(null), "--");
            assert.strictEqual(formatScorePercent(undefined), "--");
            assert.strictEqual(formatScorePercent("bad"), "--");
        });

        test("formatRatePercent formats percentage rates", () => {
            assert.strictEqual(formatRatePercent(3.5), "3.50%");
            assert.strictEqual(formatRatePercent(100), "100.00%");
            assert.strictEqual(formatRatePercent(0), "0.00%");
        });

        test("formatRatePercent returns placeholder for invalid inputs", () => {
            assert.strictEqual(formatRatePercent(null), "--");
            assert.strictEqual(formatRatePercent(undefined), "--");
            assert.strictEqual(formatRatePercent("bad"), "--");
        });

        test("formatTimestamp strips ISO T and subsecond digits", () => {
            assert.strictEqual(formatTimestamp("2026-11-24T14:30:15.123456"), "2026-11-24 14:30:15");
            assert.strictEqual(formatTimestamp("2026-11-24T09:12:00Z"), "2026-11-24 09:12:00Z");
        });

        test("formatTimestamp handles null or non-string inputs", () => {
            assert.strictEqual(formatTimestamp(null), "--");
            assert.strictEqual(formatTimestamp(undefined), "--");
            assert.strictEqual(formatTimestamp(12345), "--");
        });
    });

    // =========================================================================
    // 4. Pagination Math
    // =========================================================================
    describe("Pagination Calculation (calculatePaginationSlice)", () => {
        test("calculates first page bounds correctly", () => {
            const slice = calculatePaginationSlice(1, 20, 55);
            assert.strictEqual(slice.page, 1);
            assert.strictEqual(slice.pageSize, 20);
            assert.strictEqual(slice.totalRecords, 55);
            assert.strictEqual(slice.totalPages, 3);
            assert.strictEqual(slice.startIndex, 1);
            assert.strictEqual(slice.endIndex, 20);
        });

        test("calculates intermediate page bounds correctly", () => {
            const slice = calculatePaginationSlice(2, 20, 55);
            assert.strictEqual(slice.startIndex, 21);
            assert.strictEqual(slice.endIndex, 40);
            assert.strictEqual(slice.totalPages, 3);
        });

        test("calculates final page bounds with partial remainder", () => {
            const slice = calculatePaginationSlice(3, 20, 55);
            assert.strictEqual(slice.startIndex, 41);
            assert.strictEqual(slice.endIndex, 55);
            assert.strictEqual(slice.totalPages, 3);
        });

        test("handles zero total records safely", () => {
            const slice = calculatePaginationSlice(1, 20, 0);
            assert.strictEqual(slice.totalRecords, 0);
            assert.strictEqual(slice.totalPages, 1);
            assert.strictEqual(slice.startIndex, 0);
            assert.strictEqual(slice.endIndex, 0);
        });

        test("clamps invalid or negative page numbers", () => {
            const slice = calculatePaginationSlice(-5, 0, -10);
            assert.strictEqual(slice.page, 1);
            assert.strictEqual(slice.pageSize, 20); // fallback default
            assert.strictEqual(slice.totalRecords, 0);
        });
    });

    // =========================================================================
    // 5. Status Badges
    // =========================================================================
    describe("Status Badges (getStatusBadgeHTML)", () => {
        test("renders FAILED status badge", () => {
            const html = getStatusBadgeHTML("FAILED", 0, false);
            assert.ok(html.includes("badge-attack"));
            assert.ok(html.includes("FAILED"));
        });

        test("renders PARTIAL status badge", () => {
            const html = getStatusBadgeHTML("PARTIAL", 0, false);
            assert.ok(html.includes("badge-info"));
            assert.ok(html.includes("PARTIAL"));
        });

        test("renders detection THREATS badge when threatCount > 0", () => {
            const html = getStatusBadgeHTML("COMPLETED", 15, false);
            assert.ok(html.includes("badge-attack"));
            assert.ok(html.includes("THREATS (15)"));
        });

        test("renders detection CLEAN badge when threatCount == 0", () => {
            const html = getStatusBadgeHTML("COMPLETED", 0, false);
            assert.ok(html.includes("badge-benign"));
            assert.ok(html.includes("CLEAN"));
        });

        test("renders forecasting ALERT badge when alertCount > 0", () => {
            const html = getStatusBadgeHTML("COMPLETED", 4, true);
            assert.ok(html.includes("badge-attack"));
            assert.ok(html.includes("ALERT (4)"));
        });

        test("renders forecasting NORMAL badge when alertCount == 0", () => {
            const html = getStatusBadgeHTML("COMPLETED", 0, true);
            assert.ok(html.includes("badge-benign"));
            assert.ok(html.includes("NORMAL"));
        });
    });

    // =========================================================================
    // 6. Summary Metric Parser
    // =========================================================================
    describe("Summary Parser (parseHistorySummary)", () => {
        test("correctly parses valid API response", () => {
            const apiData = {
                status: "success",
                summary: {
                    detection: {
                        total_sessions: 8,
                        total_flows: 15400,
                        total_attacks: 340
                    },
                    forecasting: {
                        total_sessions: 5,
                        total_flows: 8900,
                        attack_windows: 12
                    },
                    overall: {
                        total_flows_inspected: 24300,
                        total_threats_identified: 352
                    }
                }
            };

            const parsed = parseHistorySummary(apiData);
            assert.strictEqual(parsed.detSessions, 8);
            assert.strictEqual(parsed.fcSessions, 5);
            assert.strictEqual(parsed.totalFlows, 24300);
            assert.strictEqual(parsed.totalAttackWindows, 12);
            assert.strictEqual(parsed.totalThreats, 352);
        });

        test("handles missing overall fields with component fallbacks", () => {
            const apiData = {
                status: "success",
                summary: {
                    detection: {
                        total_sessions: 2,
                        total_flows: 500,
                        total_attacks: 10
                    },
                    forecasting: {
                        total_sessions: 3,
                        total_flows: 600,
                        attack_windows: 2
                    }
                }
            };

            const parsed = parseHistorySummary(apiData);
            assert.strictEqual(parsed.detSessions, 2);
            assert.strictEqual(parsed.fcSessions, 3);
            assert.strictEqual(parsed.totalFlows, 1100); // 500 + 600 fallback
            assert.strictEqual(parsed.totalAttackWindows, 2);
            assert.strictEqual(parsed.totalThreats, 12); // 10 + 2 fallback
        });

        test("returns zeroes for malformed or null API response", () => {
            const parsed = parseHistorySummary(null);
            assert.strictEqual(parsed.detSessions, 0);
            assert.strictEqual(parsed.fcSessions, 0);
            assert.strictEqual(parsed.totalFlows, 0);
            assert.strictEqual(parsed.totalAttackWindows, 0);
            assert.strictEqual(parsed.totalThreats, 0);
        });
    });

    // =========================================================================
    // 7. Detection Doughnut Chart Data Preparation
    // =========================================================================
    describe("Detection Doughnut Data Preparation (prepareDetectionDoughnutData)", () => {
        test("prepares chart datasets from class distribution map", () => {
            const dist = {
                "BENIGN": 12000,
                "DDoS": 450,
                "PortScan": 120
            };

            const data = prepareDetectionDoughnutData(dist);
            assert.deepStrictEqual(data.labels, ["BENIGN", "DDoS", "PortScan"]);
            assert.strictEqual(data.datasets.length, 1);
            assert.deepStrictEqual(data.datasets[0].data, [12000, 450, 120]);
            // BENIGN is emerald green
            assert.strictEqual(data.datasets[0].backgroundColor[0], "rgba(16, 185, 129, 0.8)");
        });

        test("handles null or non-object distribution safely", () => {
            const data = prepareDetectionDoughnutData(null);
            assert.deepStrictEqual(data.labels, []);
            assert.deepStrictEqual(data.datasets[0].data, []);
        });
    });

    // =========================================================================
    // 8. Forecasting Timeline Chart Data Preparation
    // =========================================================================
    describe("Forecasting Timeline Data Preparation (prepareForecastingTimelineData)", () => {
        test("prioritizes model_decision_score over attack_probability and formats threshold", () => {
            const windows = [
                {
                    window_index: 0,
                    window_timestamp: "2026-11-24 10:00:00",
                    model_decision_score: 0.0512,
                    attack_probability: 0.0512
                },
                {
                    window_index: 1,
                    window_timestamp: "2026-11-24 10:01:00",
                    model_decision_score: 0.1850,
                    attack_probability: 0.1850
                }
            ];

            const chartData = prepareForecastingTimelineData(windows, 0.12);

            assert.strictEqual(chartData.labels.length, 2);
            assert.strictEqual(chartData.labels[0], "10:00:00");
            assert.strictEqual(chartData.labels[1], "10:01:00");

            assert.strictEqual(chartData.datasets.length, 2);

            const scoreDataset = chartData.datasets[0];
            const thresholdDataset = chartData.datasets[1];

            // Verify score candor label: MUST state tree votes, NOT calibrated probabilities
            assert.strictEqual(scoreDataset.label, "Model Decision Score (Tree Votes)");
            assert.deepStrictEqual(scoreDataset.data, [0.0512, 0.185]);

            // Point colors: cyan for < 0.12, red for >= 0.12
            assert.strictEqual(scoreDataset.pointBackgroundColor[0], "rgba(6, 182, 212, 1)");
            assert.strictEqual(scoreDataset.pointBackgroundColor[1], "rgba(239, 68, 68, 1)");

            // Threshold dataset
            assert.strictEqual(thresholdDataset.label, "Decision Threshold (θ = 0.12)");
            assert.deepStrictEqual(thresholdDataset.data, [0.12, 0.12]);
        });

        test("falls back to attack_probability if model_decision_score is absent", () => {
            const windows = [
                {
                    window_index: 0,
                    window_timestamp: "2026-11-24 12:00:00",
                    attack_probability: 0.1425
                }
            ];

            const chartData = prepareForecastingTimelineData(windows, 0.12);
            assert.deepStrictEqual(chartData.datasets[0].data, [0.1425]);
            assert.strictEqual(chartData.datasets[0].pointBackgroundColor[0], "rgba(239, 68, 68, 1)");
        });

        test("handles empty records array safely", () => {
            const chartData = prepareForecastingTimelineData([], 0.12);
            assert.deepStrictEqual(chartData.labels, []);
            assert.deepStrictEqual(chartData.datasets[0].data, []);
            assert.deepStrictEqual(chartData.datasets[1].data, []);
        });
    });

    // =========================================================================
    // 9. Controller Instantiation & Default State
    // =========================================================================
    describe("HistoryController Initial State", () => {
        test("initializes with default pagination, filters, and null charts", () => {
            const controller = new HistoryController();
            assert.strictEqual(controller.activeCategory, "detection");
            assert.strictEqual(controller.detectionState.page, 1);
            assert.strictEqual(controller.detectionState.limit, 20);
            assert.strictEqual(controller.detectionState.status, "ALL");
            assert.strictEqual(controller.forecastingState.page, 1);
            assert.strictEqual(controller.forecastingState.limit, 20);
            assert.strictEqual(controller.forecastingState.status, "ALL");
            assert.strictEqual(controller.detectionChart, null);
            assert.strictEqual(controller.forecastingChart, null);
            assert.strictEqual(controller.pendingDeletion, null);
        });
    });
});
