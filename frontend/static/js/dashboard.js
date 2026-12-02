/**
 * ==============================================================================
 * AI-Based Network Attack Forecasting - Dashboard Engine
 * Handles real-time model health queries, metrics integration, and honest UX states.
 * Aligned with flat /api/health and /api/metrics backend response schemas.
 * ==============================================================================
 */

// Global Chart.js instances for lifecycle management
let attackTypeChartInstance = null;
let trafficTrendChartInstance = null;

if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
        initDashboard();
    });
}

function initDashboard() {
    // Initial fetch of system health and telemetry metrics
    fetchHealthStatus();
    fetchMetricsTelemetry();

    // Setup manual refresh button
    const refreshBtn = document.getElementById("refresh-dashboard-btn");
    if (refreshBtn) {
        refreshBtn.addEventListener("click", () => {
            refreshBtn.classList.add("loading");
            const tasks = [fetchHealthStatus(), fetchMetricsTelemetry()];
            if (typeof window !== "undefined" && typeof window.fetchGlobalUnreadAlertsCount === "function") {
                tasks.push(window.fetchGlobalUnreadAlertsCount());
            }
            Promise.all(tasks).finally(() => {
                refreshBtn.classList.remove("loading");
            });
        });
    }

    // Auto-poll health, telemetry, and unread alert badge every 30 seconds
    setInterval(() => {
        fetchHealthStatus();
        fetchMetricsTelemetry();
        if (typeof window !== "undefined" && typeof window.fetchGlobalUnreadAlertsCount === "function") {
            window.fetchGlobalUnreadAlertsCount();
        }
    }, 30000);
}

/**
 * Applies flat /api/health response data to DOM elements.
 * Separated for testability and clean state updates.
 *
 * Expected backend schema:
 * {
 *   "status": "healthy" | "degraded",
 *   "application": "AI-Based Network Attack Forecasting System",
 *   "detection_model_loaded": boolean,
 *   "expected_feature_count": number,
 *   "supported_class_count": number,
 *   "forecasting_model_loaded": boolean,
 *   "forecasting_expected_feature_count": number,
 *   "forecasting_threshold": number | null
 * }
 */
function applyHealthData(data) {
    if (!data || typeof data !== "object") {
        applyHealthError();
        return;
    }

    const isHealthy = data.status === "healthy";
    const detLoaded = Boolean(data.detection_model_loaded);
    const fcLoaded = Boolean(data.forecasting_model_loaded);

    // 1. Top-bar Health Pill
    const healthPill = document.getElementById("health-pill");
    const healthPillText = document.getElementById("health-pill-text");
    if (healthPill && healthPillText) {
        healthPill.className = `health-pill ${isHealthy ? "healthy" : "degraded"}`;
        healthPillText.textContent = isHealthy ? "Engines Ready" : "Degraded Service";
    }

    // 2. Sidebar Status Indicator
    const systemDot = document.getElementById("system-dot");
    const systemLabel = document.getElementById("system-label");
    const systemDetail = document.getElementById("system-detail");
    if (systemDot && systemLabel && systemDetail) {
        systemDot.className = `status-dot ${isHealthy ? "healthy" : "degraded"}`;
        systemLabel.textContent = isHealthy ? "Operational" : "Degraded";

        if (isHealthy) {
            systemDetail.textContent = "Dual ML Engines Active";
        } else if (!detLoaded && !fcLoaded) {
            systemDetail.textContent = "All Engines Offline";
        } else if (!detLoaded) {
            systemDetail.textContent = "Detection Engine Offline";
        } else {
            systemDetail.textContent = "Forecasting Engine Offline";
        }
    }

    // 3. Detection Engine Card
    const detBadge = document.getElementById("detection-status-badge");
    const detClasses = document.getElementById("det-class-count");
    const detFeatures = document.getElementById("det-feature-count");

    if (detBadge) {
        detBadge.className = `status-badge ${detLoaded ? "healthy" : "degraded"}`;
        detBadge.textContent = detLoaded ? "Ready (Online)" : "Unavailable";
    }
    if (detClasses) {
        detClasses.textContent = detLoaded && typeof data.supported_class_count === "number" && data.supported_class_count > 0
            ? `${data.supported_class_count} Flow Classes`
            : "Unavailable";
    }
    if (detFeatures) {
        detFeatures.textContent = detLoaded && typeof data.expected_feature_count === "number" && data.expected_feature_count > 0
            ? `${data.expected_feature_count} Features`
            : "Unavailable";
    }

    // 4. Forecasting Engine Card
    const fcBadge = document.getElementById("forecasting-status-badge");
    const fcFeatures = document.getElementById("fc-feature-count");
    const fcThreshold = document.getElementById("fc-threshold");

    if (fcBadge) {
        fcBadge.className = `status-badge ${fcLoaded ? "healthy" : "degraded"}`;
        fcBadge.textContent = fcLoaded ? "Ready (Online)" : "Unavailable";
    }
    if (fcFeatures) {
        fcFeatures.textContent = fcLoaded && typeof data.forecasting_expected_feature_count === "number" && data.forecasting_expected_feature_count > 0
            ? `${data.forecasting_expected_feature_count} Features (Base + Lags)`
            : "Unavailable";
    }
    if (fcThreshold) {
        if (fcLoaded && data.forecasting_threshold !== undefined && data.forecasting_threshold !== null) {
            fcThreshold.innerHTML = `&theta; = ${data.forecasting_threshold}`;
        } else {
            fcThreshold.textContent = "Unavailable";
        }
    }

    // 5. Detection Page Status Indicator (if on /detection view)
    const detPageStatus = document.getElementById("det-page-status");
    if (detPageStatus) {
        detPageStatus.textContent = detLoaded
            ? `Engine Ready (${data.expected_feature_count || 70} Features)`
            : "Engine Offline";
    }
}

/**
 * Gracefully handles unresolvable /api/health failures.
 */
function applyHealthError() {
    const healthPill = document.getElementById("health-pill");
    const healthPillText = document.getElementById("health-pill-text");
    if (healthPill && healthPillText) {
        healthPill.className = "health-pill degraded";
        healthPillText.textContent = "Health Check Failed";
    }

    const systemDot = document.getElementById("system-dot");
    const systemLabel = document.getElementById("system-label");
    const systemDetail = document.getElementById("system-detail");
    if (systemDot && systemLabel && systemDetail) {
        systemDot.className = "status-dot degraded";
        systemLabel.textContent = "Unavailable";
        systemDetail.textContent = "API Health Check Unreachable";
    }

    const detBadge = document.getElementById("detection-status-badge");
    if (detBadge) {
        detBadge.className = "status-badge degraded";
        detBadge.textContent = "Unavailable";
    }

    const fcBadge = document.getElementById("forecasting-status-badge");
    if (fcBadge) {
        fcBadge.className = "status-badge degraded";
        fcBadge.textContent = "Unavailable";
    }

    const detPageStatus = document.getElementById("det-page-status");
    if (detPageStatus) {
        detPageStatus.textContent = "Engine Offline";
    }
}

/**
 * Queries GET /api/health to inspect model readiness dynamically.
 * Consumes flat response fields directly.
 */
async function fetchHealthStatus() {
    try {
        const response = await fetch("/api/health");
        // Status 200 (healthy) or 503 (degraded) both return valid health JSON
        const data = await response.json();
        applyHealthData(data);
    } catch (err) {
        console.warn("Failed to query /api/health:", err);
        applyHealthError();
    }
}

/**
 * Applies current-process in-memory activity counters (zeroed on Flask restart).
 * @param {object|null} proc
 */
function applyProcessMetrics(proc) {
    const detRuns = proc && typeof proc.detection_runs === "number" ? proc.detection_runs : 0;
    const detFlows = proc && typeof proc.detection_flows_analyzed === "number" ? proc.detection_flows_analyzed : 0;
    const detAttacks = proc && typeof proc.detection_attacks_detected === "number" ? proc.detection_attacks_detected : 0;
    const fcRuns = proc && typeof proc.forecasting_runs === "number" ? proc.forecasting_runs : 0;
    const fcWindows = proc && typeof proc.forecasting_windows_evaluated === "number" ? proc.forecasting_windows_evaluated : 0;
    const fcAttacks = proc && typeof proc.forecasting_attack_windows === "number" ? proc.forecasting_attack_windows : 0;
    const startedAt = proc && proc.started_at ? String(proc.started_at) : null;

    const elDetRuns = document.getElementById("proc-detection-runs");
    const elDetFlows = document.getElementById("proc-detection-flows");
    const elDetAttacks = document.getElementById("proc-attacks-detected");
    const elFcRuns = document.getElementById("proc-forecast-runs");
    const elFcWindows = document.getElementById("proc-forecast-windows");
    const elFcAttacks = document.getElementById("proc-forecast-attacks");
    const elStarted = document.getElementById("proc-started-at");

    if (elDetRuns) elDetRuns.textContent = detRuns.toLocaleString();
    if (elDetFlows) elDetFlows.textContent = `${detFlows.toLocaleString()} flows analyzed since startup`;
    if (elDetAttacks) elDetAttacks.textContent = detAttacks.toLocaleString();
    if (elFcRuns) elFcRuns.textContent = fcRuns.toLocaleString();
    if (elFcWindows) elFcWindows.textContent = `${fcWindows.toLocaleString()} windows evaluated since startup`;
    if (elFcAttacks) elFcAttacks.textContent = fcAttacks.toLocaleString();
    if (elStarted) {
        elStarted.textContent = startedAt
            ? `Process started ${startedAt} (resets on restart)`
            : "In-memory only; resets on restart";
    }
}

/**
 * Applies latest completed persisted detection and forecasting session snapshots.
 * Never fabricates timestamps or counts when no completed session exists.
 * @param {object|null} latestDet
 * @param {object|null} latestFc
 */
function applyLatestSessions(latestDet, latestFc) {
    const detFile = document.getElementById("latest-det-filename");
    const detBadge = document.getElementById("latest-det-badge");
    const detTs = document.getElementById("latest-det-timestamp");
    const detFlows = document.getElementById("latest-det-flows");
    const detAttacks = document.getElementById("latest-det-attacks");

    if (latestDet && typeof latestDet === "object") {
        const attacks = typeof latestDet.malicious_count === "number" ? latestDet.malicious_count : 0;
        const flows = typeof latestDet.total_flows === "number" ? latestDet.total_flows : 0;
        const topAtk = latestDet.top_attack_type && latestDet.top_attack_type !== "NONE"
            ? ` (${latestDet.top_attack_type})`
            : "";

        if (detFile) detFile.textContent = latestDet.filename || latestDet.session_id || "Persisted Session";
        if (detBadge) {
            detBadge.className = `status-badge ${attacks > 0 ? "degraded" : "healthy"}`;
            detBadge.textContent = attacks > 0 ? "Threats Found" : "Clean";
        }
        if (detTs) detTs.textContent = latestDet.timestamp || "--";
        if (detFlows) detFlows.textContent = `${flows.toLocaleString()} Flows`;
        if (detAttacks) detAttacks.textContent = `${attacks.toLocaleString()} Attacks${topAtk}`;
    } else {
        if (detFile) detFile.textContent = "No completed detection sessions persisted";
        if (detBadge) {
            detBadge.className = "status-badge";
            detBadge.textContent = "No History";
        }
        if (detTs) detTs.textContent = "--";
        if (detFlows) detFlows.textContent = "--";
        if (detAttacks) detAttacks.textContent = "--";
    }

    const fcFile = document.getElementById("latest-fc-filename");
    const fcBadge = document.getElementById("latest-fc-badge");
    const fcTs = document.getElementById("latest-fc-timestamp");
    const fcWindows = document.getElementById("latest-fc-windows");
    const fcResult = document.getElementById("latest-fc-result");

    if (latestFc && typeof latestFc === "object") {
        const attackWin = typeof latestFc.attack_windows === "number" ? latestFc.attack_windows : 0;
        const validSamples = typeof latestFc.valid_samples === "number"
            ? latestFc.valid_samples
            : (typeof latestFc.windows_aggregated === "number" ? latestFc.windows_aggregated : 0);
        const statusStr = latestFc.latest_forecast_status || (attackWin > 0 ? "ATTACK FORECAST" : "NORMAL TRAFFIC");
        const scoreVal = typeof latestFc.latest_decision_score === "number"
            ? `${(latestFc.latest_decision_score * 100).toFixed(2)}%`
            : "--";

        if (fcFile) fcFile.textContent = latestFc.filename || latestFc.session_id || "Persisted Session";
        if (fcBadge) {
            fcBadge.className = `status-badge ${statusStr === "ATTACK FORECAST" || attackWin > 0 ? "degraded" : "healthy"}`;
            fcBadge.textContent = statusStr === "ATTACK FORECAST" ? "Attack Forecast" : "Normal Traffic";
        }
        if (fcTs) fcTs.textContent = latestFc.timestamp || "--";
        if (fcWindows) fcWindows.textContent = `${validSamples.toLocaleString()} Evaluated / ${attackWin.toLocaleString()} Attack`;
        if (fcResult) fcResult.textContent = `${statusStr} (Score ${scoreVal})`;
    } else {
        if (fcFile) fcFile.textContent = "No completed forecasting sessions persisted";
        if (fcBadge) {
            fcBadge.className = "status-badge";
            fcBadge.textContent = "No History";
        }
        if (fcTs) fcTs.textContent = "--";
        if (fcWindows) fcWindows.textContent = "--";
        if (fcResult) fcResult.textContent = "--";
    }
}

/**
 * Applies flat /api/metrics response data to DOM elements.
 * Separated for testability and clean state updates.
 */
function applyMetricsData(data) {
    if (!data || typeof data !== "object") {
        applyMetricsError();
        return;
    }

    const total = typeof data.total_flows_inspected === "number" ? data.total_flows_inspected : 0;
    const attacks = typeof data.attacks_detected === "number" ? data.attacks_detected : 0;
    const breakdown = (data.attack_distribution && typeof data.attack_distribution === "object") ? data.attack_distribution : {};
    const riskLevel = typeof data.risk_level === "string" ? data.risk_level : (attacks > 0 ? "ELEVATED" : "NOMINAL");
    const meta = (data.telemetry_metadata && typeof data.telemetry_metadata === "object") ? data.telemetry_metadata : {};

    // Optional forecast windows count if provided by backend; otherwise honest N/A
    let windowsVal = null;
    const rawWindows = data.forecasted_attack_windows !== undefined
        ? data.forecasted_attack_windows
        : data.forecasted_windows_count;

    if (
        typeof rawWindows === "number" &&
        Number.isFinite(rawWindows) &&
        !Number.isNaN(rawWindows) &&
        rawWindows >= 0
    ) {
        windowsVal = rawWindows;
    }

    // Update All-Time Historical KPI Elements
    const kpiTotal = document.getElementById("kpi-total-flows");
    const kpiAttacks = document.getElementById("kpi-attacks-detected");
    const kpiWindows = document.getElementById("kpi-forecasted-windows");
    const kpiRisk = document.getElementById("kpi-risk-level");
    const kpiRiskHint = document.getElementById("kpi-risk-hint");
    const activityBadge = document.getElementById("activity-count-badge");

    if (kpiTotal) kpiTotal.textContent = total.toLocaleString();
    if (kpiAttacks) kpiAttacks.textContent = attacks.toLocaleString();
    if (kpiWindows) {
        kpiWindows.textContent = windowsVal !== null ? windowsVal.toLocaleString() : "N/A";
    }

    if (kpiRisk) {
        kpiRisk.textContent = riskLevel;
        if (riskLevel === "CRITICAL" || riskLevel === "ELEVATED" || attacks > 0) {
            kpiRisk.className = "kpi-val";
            kpiRisk.style.color = "var(--accent-danger)";
        } else {
            kpiRisk.className = "kpi-val nominal";
            kpiRisk.style.color = "var(--accent-success)";
        }
    }

    if (kpiRiskHint) {
        if (riskLevel === "CRITICAL") {
            kpiRiskHint.textContent = "Unread CRITICAL alerts require review";
        } else if (riskLevel === "ELEVATED") {
            kpiRiskHint.textContent = "Historical attacks or warnings on record";
        } else {
            kpiRiskHint.textContent = "No persisted threats or unread alerts";
        }
    }

    const temporalTrend = (data && Array.isArray(data.temporal_trend)) ? data.temporal_trend : [];
    const recentActivity = (data && Array.isArray(data.recent_activity)) ? data.recent_activity : [];
    const totalAlertsCount = typeof meta.total_alerts_count === "number" ? meta.total_alerts_count : recentActivity.length;

    if (activityBadge) {
        if (totalAlertsCount > 0) {
            activityBadge.textContent = `Showing ${recentActivity.length} of ${totalAlertsCount.toLocaleString()} Historical Alerts`;
        } else {
            activityBadge.textContent = "0 Historical Alerts";
        }
    }

    // Update current-process counters and latest completed session cards
    applyProcessMetrics(data.current_process || null);
    applyLatestSessions(data.latest_detection_session || null, data.latest_forecasting_session || null);

    // Chart handling: evaluate Attack Distribution and Temporal Trend independently
    const hasAttackBreakdown = Object.keys(breakdown).length > 0;
    const hasTemporalTrend = temporalTrend.length > 0;

    if (!hasAttackBreakdown && !hasTemporalTrend) {
        renderEmptyCharts(total);
    } else {
        renderActiveCharts(breakdown, temporalTrend, total);
    }

    // Render persisted security activity feed
    renderRecentActivity(recentActivity, total);
}

/**
 * Handles unresolvable /api/metrics failures honestly.
 */
function applyMetricsError() {
    const kpiTotal = document.getElementById("kpi-total-flows");
    const kpiAttacks = document.getElementById("kpi-attacks-detected");
    const kpiWindows = document.getElementById("kpi-forecasted-windows");
    const kpiRisk = document.getElementById("kpi-risk-level");
    const kpiRiskHint = document.getElementById("kpi-risk-hint");
    const activityBadge = document.getElementById("activity-count-badge");

    if (kpiTotal) kpiTotal.textContent = "0";
    if (kpiAttacks) kpiAttacks.textContent = "0";
    if (kpiWindows) kpiWindows.textContent = "Unavailable";
    if (kpiRisk) {
        kpiRisk.textContent = "NOMINAL";
        kpiRisk.className = "kpi-val nominal";
        kpiRisk.style.color = "var(--accent-success)";
    }
    if (kpiRiskHint) kpiRiskHint.textContent = "Metrics endpoint unreachable";
    if (activityBadge) {
        activityBadge.textContent = "0 Historical Alerts";
    }

    applyProcessMetrics(null);
    applyLatestSessions(null, null);
    renderEmptyCharts(0);
    renderRecentActivity([], 0);
}

/**
 * Queries GET /api/metrics to populate KPI counters and charts.
 * Consumes flat response fields directly.
 */
async function fetchMetricsTelemetry() {
    try {
        const response = await fetch("/api/metrics");
        if (!response.ok) {
            applyMetricsError();
            return;
        }
        const data = await response.json();
        applyMetricsData(data);
    } catch (err) {
        console.warn("Telemetry metrics unavailable, maintaining honest baseline empty state:", err);
        applyMetricsError();
    }
}

/**
 * Renders honest empty-state overlays over charts when no data exists.
 * @param {number} [totalFlows=0] - Total persisted detection flows (distinguishes BENIGN-only vs no history)
 */
function renderEmptyCharts(totalFlows = 0) {
    renderEmptyAttackChart(totalFlows);
    renderEmptyTrendChart();
}

function renderEmptyAttackChart(totalFlows = 0) {
    const attackOverlay = document.getElementById("attack-chart-empty");
    const attackMsg = document.getElementById("attack-chart-empty-msg");
    const attackSub = document.getElementById("attack-chart-empty-sub");

    if (attackOverlay) attackOverlay.classList.remove("hidden");
    if (attackMsg && attackSub) {
        if (totalFlows > 0) {
            attackMsg.textContent = `All ${totalFlows.toLocaleString()} persisted flows are BENIGN (0 attacks).`;
            attackSub.textContent = "No non-BENIGN attack categories recorded in persisted detection history.";
        } else {
            attackMsg.textContent = "No persisted detection history logged yet.";
            attackSub.textContent = "Submit flows to populate historical attack distribution.";
        }
    }

    if (attackTypeChartInstance) {
        try {
            attackTypeChartInstance.destroy();
        } catch (_) {}
        attackTypeChartInstance = null;
    }
}

function renderEmptyTrendChart() {
    const trendOverlay = document.getElementById("trend-chart-empty");
    if (trendOverlay) trendOverlay.classList.remove("hidden");

    if (trafficTrendChartInstance) {
        try {
            trafficTrendChartInstance.destroy();
        } catch (_) {}
        trafficTrendChartInstance = null;
    }
}

/**
 * Escapes unsafe HTML characters to prevent XSS.
 * @param {any} str - Input value to sanitize
 * @returns {string} Sanitized string
 */
function escapeHTML(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

/**
 * Renders persisted security activity feed into #activity-container.
 * @param {Array} events - List of recent alert/event dictionaries
 * @param {number} totalFlows - Total flows inspected
 */
function renderRecentActivity(events, totalFlows = 0) {
    const container = document.getElementById("activity-container");
    if (!container) return;

    if (!Array.isArray(events) || events.length === 0) {
        container.innerHTML = `
            <div class="empty-activity-box">
                <div class="empty-icon">🛡️</div>
                <h4>No Network Activity Logged Yet</h4>
                <p>The system is initialized and standing by. Ingest network flow data using the detection engine or upload a continuous 60-second flow CSV to observe live telemetry.</p>
                <div class="action-buttons-group">
                    <a href="/detection" class="btn secondary-btn">Inspect Traffic Flow</a>
                    <a href="/predict" class="btn primary-btn">Forecast Attack Potential</a>
                </div>
            </div>
        `;
        return;
    }

    const rows = events.map(ev => {
        const sev = String(ev.severity || "").toUpperCase();
        const isCrit = sev === "CRITICAL";
        const badgeClass = isCrit ? "badge-attack" : (sev === "WARNING" ? "badge-warning" : "badge-info");
        const ts = escapeHTML(String(ev.timestamp || "--").replace("T", " ").split(".")[0]);
        const title = escapeHTML(ev.title || "Security Event");
        const sub = escapeHTML(ev.subsystem || "SYSTEM");
        const attack = escapeHTML(ev.attack_type || "NONE");
        const readTag = ev.is_read ? "Historical (Read)" : "Historical (Unread)";

        return `
            <div class="activity-row" style="display: flex; justify-content: space-between; align-items: center; padding: 0.75rem 1rem; border-bottom: 1px solid var(--border-color); gap: 1rem;">
                <div style="display: flex; align-items: center; gap: 0.75rem; min-width: 0;">
                    <span style="font-size: 1.1rem;">${isCrit ? "🚨" : "⚠️"}</span>
                    <div style="min-width: 0;">
                        <div style="font-weight: 600; color: var(--text-primary); font-size: 0.9rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${title}</div>
                        <div style="font-size: 0.75rem; color: var(--text-secondary);">${sub} &bull; Attack: <span style="color: ${isCrit ? "var(--accent-danger)" : "var(--accent-warning)"}; font-weight: 600;">${attack}</span> &bull; <span>${readTag}</span></div>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 0.75rem; flex-shrink: 0;">
                    <span class="badge ${badgeClass}">${escapeHTML(ev.severity || "INFO")}</span>
                    <span style="font-size: 0.75rem; color: var(--text-muted);">${ts}</span>
                </div>
            </div>
        `;
    }).join("");

    container.innerHTML = `<div class="activity-list" style="display: flex; flex-direction: column;">${rows}</div>`;
}

/**
 * Renders Chart.js visualizations independently when historical records exist.
 * Handles BENIGN-only detection history and forecasting-only history honestly.
 * @param {object} breakdown - Attack category counts
 * @param {Array} temporalTrend - Chronological forecasting data points
 * @param {number} [totalFlows=0] - Total persisted detection flows
 */
function renderActiveCharts(breakdown, temporalTrend = [], totalFlows = 0) {
    const attackOverlay = document.getElementById("attack-chart-empty");
    const trendOverlay = document.getElementById("trend-chart-empty");

    const hasBreakdown = breakdown && typeof breakdown === "object" && Object.keys(breakdown).length > 0;
    const hasTrend = Array.isArray(temporalTrend) && temporalTrend.length > 0;

    // 1. Detected Attack Distribution Doughnut Chart
    if (hasBreakdown) {
        if (attackOverlay) attackOverlay.classList.add("hidden");
        const attackCtx = document.getElementById("attackTypeChart");
        if (attackCtx && typeof Chart !== "undefined") {
            const labels = Object.keys(breakdown);
            const counts = Object.values(breakdown);

            if (attackTypeChartInstance) {
                try {
                    attackTypeChartInstance.destroy();
                } catch (_) {}
            }

            attackTypeChartInstance = new Chart(attackCtx, {
                type: "doughnut",
                data: {
                    labels: labels.length ? labels : ["BENIGN"],
                    datasets: [{
                        data: counts.length ? counts : [1],
                        backgroundColor: [
                            "#10b981", "#ef4444", "#f59e0b", "#06b6d4",
                            "#8b5cf6", "#ec4899", "#3b82f6", "#14b8a6"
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
                            labels: { color: "#94a3b8", boxWidth: 12, padding: 10 }
                        }
                    }
                }
            });
        }
    } else {
        renderEmptyAttackChart(totalFlows);
    }

    // 2. Historical Forecasting Score Trend Line Chart
    if (hasTrend) {
        if (trendOverlay) trendOverlay.classList.add("hidden");
        const trendCtx = document.getElementById("trafficTrendChart");
        if (trendCtx && typeof Chart !== "undefined") {
            if (trafficTrendChartInstance) {
                try {
                    trafficTrendChartInstance.destroy();
                } catch (_) {}
            }

            const trendLabels = temporalTrend.map(p => {
                const raw = String(p.timestamp || "");
                const clean = raw.replace("T", " ").split(".")[0];
                return clean ? clean.split(" ")[1] || clean : (p.session_id || "Window");
            });
            const scores = temporalTrend.map(p => typeof p.decision_score === "number" ? p.decision_score : 0.0);
            const thresholdVal = typeof temporalTrend[0].threshold === "number" ? temporalTrend[0].threshold : 0.12;

            trafficTrendChartInstance = new Chart(trendCtx, {
                type: "line",
                data: {
                    labels: trendLabels,
                    datasets: [
                        {
                            label: "Historical Session Decision Score",
                            data: scores,
                            borderColor: "#06b6d4",
                            backgroundColor: "rgba(6, 182, 212, 0.15)",
                            fill: true,
                            tension: 0.3,
                            pointRadius: 4,
                            pointBackgroundColor: scores.map(s => s >= thresholdVal ? "#ef4444" : "#10b981")
                        },
                        {
                            label: `Threshold (\u03B8 = ${thresholdVal})`,
                            data: Array(scores.length).fill(thresholdVal),
                            borderColor: "#ef4444",
                            borderDash: [5, 5],
                            fill: false,
                            pointRadius: 0
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: {
                            min: 0,
                            max: 1.0,
                            grid: { color: "rgba(255, 255, 255, 0.05)" },
                            ticks: { color: "#94a3b8" }
                        },
                        x: {
                            grid: { color: "rgba(255, 255, 255, 0.05)" },
                            ticks: { color: "#94a3b8" }
                        }
                    },
                    plugins: {
                        legend: {
                            position: "bottom",
                            labels: { color: "#94a3b8", boxWidth: 12, padding: 10 }
                        }
                    }
                }
            });
        }
    } else {
        renderEmptyTrendChart();
    }
}

// Export for Node.js unit testing environments
if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        applyHealthData,
        applyHealthError,
        applyMetricsData,
        applyMetricsError,
        applyProcessMetrics,
        applyLatestSessions,
        renderEmptyCharts,
        renderActiveCharts,
        renderRecentActivity,
        escapeHTML
    };
}
