/**
 * Unit Tests for Dashboard JavaScript Frontend Logic (Phase 7.1.2)
 * Tests schema parsing, DOM updates, empty states, and failure recovery.
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert");

// Mock DOM environment
function createMockElement(id) {
    return {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        classList: {
            _classes: new Set(),
            add(c) { this._classes.add(c); },
            remove(c) { this._classes.delete(c); },
            contains(c) { return this._classes.has(c); }
        },
        style: {}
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
    }
};

const dashboard = require("../frontend/static/js/dashboard.js");

describe("Dashboard Frontend Schema Integration (Phase 7.1.2)", () => {

    beforeEach(() => {
        mockElements = {};
        // Pre-create standard elements
        const ids = [
            "health-pill", "health-pill-text", "system-dot", "system-label", "system-detail",
            "detection-status-badge", "det-class-count", "det-feature-count",
            "forecasting-status-badge", "fc-feature-count", "fc-threshold",
            "det-page-status", "kpi-total-flows", "kpi-attacks-detected",
            "kpi-forecasted-windows", "kpi-risk-level", "activity-count-badge",
            "attack-chart-empty", "trend-chart-empty"
        ];
        ids.forEach(id => {
            mockElements[id] = createMockElement(id);
        });
    });

    test("1. Health response with both models loaded", () => {
        const payload = {
            status: "healthy",
            application: "AI-Based Network Attack Forecasting System",
            detection_model_loaded: true,
            expected_feature_count: 70,
            supported_class_count: 15,
            forecasting_model_loaded: true,
            forecasting_expected_feature_count: 29,
            forecasting_threshold: 0.12
        };

        dashboard.applyHealthData(payload);

        // Top-bar pill
        assert.equal(mockElements["health-pill"].className, "health-pill healthy");
        assert.equal(mockElements["health-pill-text"].textContent, "Engines Ready");

        // Sidebar indicator
        assert.equal(mockElements["system-dot"].className, "status-dot healthy");
        assert.equal(mockElements["system-label"].textContent, "Operational");
        assert.equal(mockElements["system-detail"].textContent, "Dual ML Engines Active");

        // Detection Card
        assert.equal(mockElements["detection-status-badge"].className, "status-badge healthy");
        assert.equal(mockElements["detection-status-badge"].textContent, "Ready (Online)");
        assert.equal(mockElements["det-class-count"].textContent, "15 Flow Classes");
        assert.equal(mockElements["det-feature-count"].textContent, "70 Features");

        // Forecasting Card
        assert.equal(mockElements["forecasting-status-badge"].className, "status-badge healthy");
        assert.equal(mockElements["forecasting-status-badge"].textContent, "Ready (Online)");
        assert.equal(mockElements["fc-feature-count"].textContent, "29 Features (Base + Lags)");
        assert.equal(mockElements["fc-threshold"].innerHTML, "&theta; = 0.12");

        // Detection Page Indicator
        assert.equal(mockElements["det-page-status"].textContent, "Engine Ready (70 Features)");
    });

    test("2. Health response with detection unavailable", () => {
        const payload = {
            status: "degraded",
            application: "AI-Based Network Attack Forecasting System",
            detection_model_loaded: false,
            expected_feature_count: 0,
            supported_class_count: 0,
            forecasting_model_loaded: true,
            forecasting_expected_feature_count: 29,
            forecasting_threshold: 0.12
        };

        dashboard.applyHealthData(payload);

        // Top-bar pill
        assert.equal(mockElements["health-pill"].className, "health-pill degraded");
        assert.equal(mockElements["health-pill-text"].textContent, "Degraded Service");

        // Sidebar indicator
        assert.equal(mockElements["system-dot"].className, "status-dot degraded");
        assert.equal(mockElements["system-label"].textContent, "Degraded");
        assert.equal(mockElements["system-detail"].textContent, "Detection Engine Offline");

        // Detection Card
        assert.equal(mockElements["detection-status-badge"].className, "status-badge degraded");
        assert.equal(mockElements["detection-status-badge"].textContent, "Unavailable");
        assert.equal(mockElements["det-class-count"].textContent, "Unavailable");
        assert.equal(mockElements["det-feature-count"].textContent, "Unavailable");

        // Forecasting Card (remains online)
        assert.equal(mockElements["forecasting-status-badge"].className, "status-badge healthy");
        assert.equal(mockElements["forecasting-status-badge"].textContent, "Ready (Online)");
        assert.equal(mockElements["fc-feature-count"].textContent, "29 Features (Base + Lags)");
        assert.equal(mockElements["fc-threshold"].innerHTML, "&theta; = 0.12");

        // Detection Page Indicator
        assert.equal(mockElements["det-page-status"].textContent, "Engine Offline");
    });

    test("3. Health response with forecasting unavailable", () => {
        const payload = {
            status: "degraded",
            application: "AI-Based Network Attack Forecasting System",
            detection_model_loaded: true,
            expected_feature_count: 70,
            supported_class_count: 15,
            forecasting_model_loaded: false,
            forecasting_expected_feature_count: 0,
            forecasting_threshold: null
        };

        dashboard.applyHealthData(payload);

        // Top-bar pill
        assert.equal(mockElements["health-pill"].className, "health-pill degraded");
        assert.equal(mockElements["health-pill-text"].textContent, "Degraded Service");

        // Sidebar indicator
        assert.equal(mockElements["system-dot"].className, "status-dot degraded");
        assert.equal(mockElements["system-label"].textContent, "Degraded");
        assert.equal(mockElements["system-detail"].textContent, "Forecasting Engine Offline");

        // Detection Card (remains online)
        assert.equal(mockElements["detection-status-badge"].className, "status-badge healthy");
        assert.equal(mockElements["detection-status-badge"].textContent, "Ready (Online)");
        assert.equal(mockElements["det-class-count"].textContent, "15 Flow Classes");
        assert.equal(mockElements["det-feature-count"].textContent, "70 Features");

        // Forecasting Card
        assert.equal(mockElements["forecasting-status-badge"].className, "status-badge degraded");
        assert.equal(mockElements["forecasting-status-badge"].textContent, "Unavailable");
        assert.equal(mockElements["fc-feature-count"].textContent, "Unavailable");
        assert.equal(mockElements["fc-threshold"].textContent, "Unavailable");
    });

    test("4. Optional KPI: Field present with value 0 displays genuine 0", () => {
        const payload = {
            total_flows_inspected: 100,
            attacks_detected: 0,
            normal_flows: 100,
            attack_distribution: {},
            risk_level: "NOMINAL",
            forecasted_attack_windows: 0
        };

        dashboard.applyMetricsData(payload);
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "0");
    });

    test("5. Optional KPI: Field present with a positive value displays formatted number", () => {
        const payload = {
            total_flows_inspected: 1250,
            attacks_detected: 42,
            normal_flows: 1208,
            attack_distribution: { "DDoS": 30, "PortScan": 12 },
            risk_level: "ELEVATED",
            forecasted_attack_windows: 5
        };

        dashboard.applyMetricsData(payload);

        assert.equal(mockElements["kpi-total-flows"].textContent, "1,250");
        assert.equal(mockElements["kpi-attacks-detected"].textContent, "42");
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "5");
        assert.equal(mockElements["kpi-risk-level"].textContent, "ELEVATED");
        assert.equal(mockElements["kpi-risk-level"].style.color, "var(--accent-danger)");
        assert.equal(mockElements["activity-count-badge"].textContent, "1,250 Events Logged");

        // When telemetry has entries, overlays are hidden
        assert.equal(mockElements["attack-chart-empty"].classList.contains("hidden"), true);
        assert.equal(mockElements["trend-chart-empty"].classList.contains("hidden"), true);
    });

    test("6. Optional KPI: Field missing displays N/A", () => {
        const payload = {
            total_flows_inspected: 50,
            attacks_detected: 0,
            normal_flows: 50,
            attack_distribution: {},
            risk_level: "NOMINAL"
            // forecasted_attack_windows intentionally omitted
        };

        dashboard.applyMetricsData(payload);
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");
    });

    test("7. Optional KPI: Field null or invalid displays N/A", () => {
        // Test null
        dashboard.applyMetricsData({
            total_flows_inspected: 10,
            attacks_detected: 0,
            forecasted_attack_windows: null
        });
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");

        // Test non-number string
        dashboard.applyMetricsData({
            total_flows_inspected: 10,
            attacks_detected: 0,
            forecasted_attack_windows: "invalid_string"
        });
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");

        // Test negative number
        dashboard.applyMetricsData({
            total_flows_inspected: 10,
            attacks_detected: 0,
            forecasted_attack_windows: -1
        });
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");

        // Test NaN
        dashboard.applyMetricsData({
            total_flows_inspected: 10,
            attacks_detected: 0,
            forecasted_attack_windows: NaN
        });
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");
    });

    test("8. Empty metrics response displays empty states", () => {
        const payload = {
            total_flows_inspected: 0,
            attacks_detected: 0,
            normal_flows: 0,
            attack_distribution: {},
            risk_level: "NOMINAL"
        };

        dashboard.applyMetricsData(payload);

        assert.equal(mockElements["kpi-total-flows"].textContent, "0");
        assert.equal(mockElements["kpi-attacks-detected"].textContent, "0");
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "N/A");
        assert.equal(mockElements["kpi-risk-level"].textContent, "NOMINAL");
        assert.equal(mockElements["kpi-risk-level"].style.color, "var(--accent-success)");
        assert.equal(mockElements["activity-count-badge"].textContent, "0 Events Logged");

        // Overlays are shown (not hidden)
        assert.equal(mockElements["attack-chart-empty"].classList.contains("hidden"), false);
        assert.equal(mockElements["trend-chart-empty"].classList.contains("hidden"), false);
    });

    test("9. API failure does not show fabricated values", () => {
        dashboard.applyHealthError();
        dashboard.applyMetricsError();

        // Health error states
        assert.equal(mockElements["health-pill"].className, "health-pill degraded");
        assert.equal(mockElements["health-pill-text"].textContent, "Health Check Failed");
        assert.equal(mockElements["system-dot"].className, "status-dot degraded");
        assert.equal(mockElements["system-label"].textContent, "Unavailable");
        assert.equal(mockElements["system-detail"].textContent, "API Health Check Unreachable");
        assert.equal(mockElements["detection-status-badge"].textContent, "Unavailable");
        assert.equal(mockElements["forecasting-status-badge"].textContent, "Unavailable");
        assert.equal(mockElements["det-page-status"].textContent, "Engine Offline");

        // Metrics error states
        assert.equal(mockElements["kpi-total-flows"].textContent, "0");
        assert.equal(mockElements["kpi-attacks-detected"].textContent, "0");
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "Unavailable");
        assert.equal(mockElements["kpi-risk-level"].textContent, "NOMINAL");
        assert.equal(mockElements["activity-count-badge"].textContent, "0 Events Logged");
        assert.equal(mockElements["attack-chart-empty"].classList.contains("hidden"), false);
        assert.equal(mockElements["trend-chart-empty"].classList.contains("hidden"), false);
    });

    test("10. renderRecentActivity populates persisted security events", () => {
        const events = [
            {
                event_id: "alt_001",
                timestamp: "2026-11-26 10:00:00",
                subsystem: "DETECTION",
                severity: "CRITICAL",
                title: "Multi-Flow DDoS Burst",
                attack_type: "DDoS"
            },
            {
                event_id: "alt_002",
                timestamp: "2026-11-26 09:30:00",
                subsystem: "FORECASTING",
                severity: "WARNING",
                title: "1-Minute Lookahead Alert",
                attack_type: "PortScan"
            }
        ];

        dashboard.renderRecentActivity(events, 1500);

        const container = mockElements["activity-container"];
        assert.ok(container);
        assert.ok(container.innerHTML.includes("Multi-Flow DDoS Burst"));
        assert.ok(container.innerHTML.includes("1-Minute Lookahead Alert"));
        assert.ok(container.innerHTML.includes("badge-attack"));
        assert.ok(container.innerHTML.includes("badge-warning"));
    });

    test("11. renderRecentActivity displays honest empty state when events list is empty", () => {
        dashboard.renderRecentActivity([], 0);

        const container = mockElements["activity-container"];
        assert.ok(container);
        assert.ok(container.innerHTML.includes("empty-activity-box"));
        assert.ok(container.innerHTML.includes("No Network Activity Logged Yet"));
    });

    test("12. escapeHTML sanitizes XSS injection payloads", () => {
        const raw = '<script>alert("xss")</script>&\'';
        const sanitized = dashboard.escapeHTML(raw);
        assert.equal(sanitized.includes("<script>"), false);
        assert.ok(sanitized.includes("&lt;script&gt;"));
        assert.ok(sanitized.includes("&amp;"));
        assert.ok(sanitized.includes("&quot;"));
        assert.ok(sanitized.includes("&#039;"));
    });

    test("13. applyMetricsData with full telemetry renders KPIs, charts, and activity", () => {
        const payload = {
            total_flows_inspected: 547962,
            attacks_detected: 6681,
            normal_flows: 541281,
            attack_distribution: { "DDoS": 5785, "Bot": 601 },
            forecasted_attack_windows: 45,
            risk_level: "CRITICAL",
            temporal_trend: [
                { session_id: "s1", timestamp: "10:00", decision_score: 0.25, threshold: 0.12 }
            ],
            recent_activity: [
                { event_id: "e1", title: "Active Attack Detected", severity: "CRITICAL", attack_type: "DDoS" }
            ]
        };

        dashboard.applyMetricsData(payload);

        assert.equal(mockElements["kpi-total-flows"].textContent, (547962).toLocaleString());
        assert.equal(mockElements["kpi-attacks-detected"].textContent, (6681).toLocaleString());
        assert.equal(mockElements["kpi-forecasted-windows"].textContent, "45");
        assert.equal(mockElements["kpi-risk-level"].textContent, "CRITICAL");
        assert.equal(mockElements["activity-count-badge"].textContent, `${(547962).toLocaleString()} Events Logged`);
        assert.ok(mockElements["activity-container"].innerHTML.includes("Active Attack Detected"));
    });

});
