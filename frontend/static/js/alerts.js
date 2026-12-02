/**
 * System Alerts & Notifications Controller (Phase 7.5.3)
 * Handles security alert presentation across Attack Detection (observed threats)
 * and Attack Forecasting (60s temporal lookaheads with frozen theta = 0.12).
 * Integrates asynchronous pagination, filtering, client-side search,
 * detail modal inspection, mark read, mark all read, and permanent deletion.
 */

// =============================================================================
// Pure Helper Functions (Exported for Unit Testing)
// =============================================================================

/**
 * Escapes unsafe HTML characters to prevent XSS.
 * @param {any} str - Input value to sanitize
 * @returns {string} Sanitized HTML string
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
 * Formats ISO timestamp string into a readable format.
 * @param {string} ts - Timestamp string
 * @returns {string} Clean formatted timestamp or "--"
 */
function formatTimestamp(ts) {
    if (!ts || typeof ts !== "string") return "--";
    const clean = ts.replace("T", " ").split(".")[0];
    return clean || "--";
}

/**
 * Formats a float decision score (0.0 to 1.0) into a percentage string (e.g. 15.00%).
 * Strictly represents uncalibrated Random Forest tree votes.
 * @param {number|string} score - Score value
 * @returns {string} Percentage string or "--"
 */
function formatScorePercent(score) {
    const num = Number(score);
    if (isNaN(num) || score === null || score === undefined) return "--";
    return (num * 100).toFixed(2) + "%";
}

/**
 * Formats the operating threshold display string based on subsystem.
 * For FORECASTING alerts, displays the frozen threshold theta = 0.12.
 * For DETECTION alerts, displays "N/A (Multiclass Flow Classification)".
 * For other alerts, displays "N/A".
 *
 * @param {object} alert - Alert record
 * @returns {string} Formatted threshold string
 */
function formatAlertThreshold(alert) {
    if (!alert) return "N/A";
    const sub = String(alert.source_subsystem || "").toUpperCase();
    if (sub === "FORECASTING") {
        return "\u03B8 = 0.12 (Frozen Operational Threshold)";
    }
    if (sub === "DETECTION") {
        return "N/A (Multiclass Flow Classification)";
    }
    return "N/A";
}

/**
 * Generates severity badge HTML with appropriate semantic class.
 * @param {string} severity - CRITICAL, WARNING, INFO
 * @returns {string} Badge HTML
 */
function getSeverityBadgeHTML(severity) {
    const sev = (severity || "INFO").toUpperCase();
    if (sev === "CRITICAL") {
        return '<span class="severity-badge critical">CRITICAL</span>';
    } else if (sev === "WARNING") {
        return '<span class="severity-badge warning">WARNING</span>';
    } else {
        return '<span class="severity-badge info">INFO</span>';
    }
}

/**
 * Generates subsystem badge HTML.
 * @param {string} subsystem - DETECTION, FORECASTING, SYSTEM
 * @returns {string} Pill HTML
 */
function getSubsystemBadgeHTML(subsystem) {
    const sub = (subsystem || "SYSTEM").toUpperCase();
    let label = sub;
    if (sub === "DETECTION") label = "DETECTION";
    else if (sub === "FORECASTING") label = "FORECASTING";
    else if (sub === "SYSTEM") label = "SYSTEM";
    return `<span class="subsystem-pill">${escapeHTML(label)}</span>`;
}

/**
 * Generates read and resolution status pill HTML.
 * @param {number|boolean} isRead - 0/1 or boolean
 * @param {number|boolean} resolved - 0/1 or boolean
 * @returns {string} Status pill HTML
 */
function getStatusBadgeHTML(isRead, resolved) {
    const readText = isRead ? "Read" : "Unread";
    const readClass = isRead ? "badge-benign" : "badge-attack";
    const resolvedText = resolved ? "Resolved" : "Active";
    return `<span class="subsystem-pill ${readClass}">${readText}</span> <span class="subsystem-pill">${resolvedText}</span>`;
}

/**
 * Calculates start index, end index, and total pages for pagination display.
 * @param {number} page - Current page (1-based)
 * @param {number} pageSize - Items per page
 * @param {number} totalRecords - Total matching records
 * @returns {object} { page, pageSize, totalRecords, totalPages, startIndex, endIndex }
 */
function calculatePaginationSlice(page, pageSize, totalRecords) {
    const safePage = Math.max(1, parseInt(page, 10) || 1);
    const safeSize = Math.max(1, parseInt(pageSize, 10) || 20);
    const safeTotal = Math.max(0, parseInt(totalRecords, 10) || 0);

    const totalPages = safeTotal > 0 ? Math.ceil(safeTotal / safeSize) : 1;
    const startIndex = safeTotal > 0 ? (safePage - 1) * safeSize + 1 : 0;
    const endIndex = Math.min(safePage * safeSize, safeTotal);

    return {
        page: safePage,
        pageSize: safeSize,
        totalRecords: safeTotal,
        totalPages,
        startIndex,
        endIndex
    };
}

/**
 * Filters a list of alert records client-side by search terms.
 * @param {Array} records - List of alert objects
 * @param {string} searchTerm - User search query
 * @returns {Array} Filtered list
 */
function filterAlertsClientSide(records, searchTerm) {
    if (!Array.isArray(records)) return [];
    if (!searchTerm || typeof searchTerm !== "string" || !searchTerm.trim()) {
        return records;
    }
    const q = searchTerm.trim().toLowerCase();
    return records.filter(item => {
        const title = (item.title || "").toLowerCase();
        const desc = (item.description || "").toLowerCase();
        const atk = (item.attack_type || "").toLowerCase();
        const sub = (item.source_subsystem || "").toLowerCase();
        const aid = (item.alert_id || "").toLowerCase();
        const sid = (item.session_id || "").toLowerCase();
        return title.includes(q) || desc.includes(q) || atk.includes(q) || sub.includes(q) || aid.includes(q) || sid.includes(q);
    });
}

/**
 * Parses and computes summary counts for KPI cards.
 * @param {Array} records - Records list or null
 * @param {object} unreadCounts - Output from /api/alerts/unread-count or null
 * @param {number} totalCount - Optional total records count from get_alerts
 * @returns {object} { totalAlerts, unreadAlerts, criticalAlerts, warningAlerts }
 */
function parseAlertsSummary(records, unreadCounts, totalCount) {
    let unread = 0;
    let criticalUnread = 0;
    let warningUnread = 0;

    if (unreadCounts && typeof unreadCounts === "object") {
        unread = Number(unreadCounts.unread_count) || 0;
        criticalUnread = Number(unreadCounts.critical_unread) || 0;
        warningUnread = Number(unreadCounts.warning_unread) || 0;
    }

    let total = typeof totalCount === "number" ? totalCount : 0;
    let criticalCount = criticalUnread;
    let warningCount = warningUnread;

    if (Array.isArray(records)) {
        if (!totalCount && totalCount !== 0) {
            total = records.length;
        }
        // Count from records if unreadCounts is not provided
        if (!unreadCounts) {
            unread = records.filter(r => !r.is_read).length;
            criticalCount = records.filter(r => (r.severity || "").toUpperCase() === "CRITICAL").length;
            warningCount = records.filter(r => (r.severity || "").toUpperCase() === "WARNING").length;
        }
    }

    return {
        totalAlerts: total,
        unreadAlerts: unread,
        criticalAlerts: criticalCount,
        warningAlerts: warningCount
    };
}

/**
 * Generates an HTML card for an individual alert item.
 * @param {object} alert - Alert record
 * @returns {string} HTML markup string
 */
function renderAlertItemHTML(alert) {
    if (!alert || typeof alert !== "object") return "";

    const severity = (alert.severity || "INFO").toUpperCase();
    const severityLower = severity.toLowerCase();
    const isUnread = !alert.is_read;
    const unreadClass = isUnread ? "unread" : "";
    const cardClass = `alert-item-card ${severityLower} ${unreadClass}`.trim();

    const title = escapeHTML(alert.title || "Security Notification");
    const desc = escapeHTML(alert.description || "No description provided.");
    const ts = formatTimestamp(alert.timestamp);
    const sub = (alert.source_subsystem || "SYSTEM").toUpperCase();
    const attackType = alert.attack_type && alert.attack_type !== "N/A" ? escapeHTML(alert.attack_type) : null;
    const alertId = escapeHTML(alert.alert_id || `legacy_${alert.id}`);
    const isForecasting = sub === "FORECASTING";

    // Unread indicator dot
    const unreadDot = isUnread ? `<span class="unread-indicator-dot ${severityLower}" title="Unread Alert"></span>` : "";

    // Action buttons
    const markReadBtn = isUnread
        ? `<button class="secondary-btn-sm btn-mark-read" data-id="${alertId}" title="Mark alert as read">Mark Read</button>`
        : `<span class="subsystem-pill" style="opacity: 0.6;">Read</span>`;

    const inspectBtn = `<button class="secondary-btn-sm btn-inspect-alert" data-id="${alertId}">Inspect</button>`;
    const deleteBtn = `<button class="danger-btn-sm btn-delete-alert" data-id="${alertId}" title="Delete alert">🗑️</button>`;

    // Meta details
    let metaHTML = `<span>🕒 ${ts}</span>`;
    if (attackType) {
        metaHTML += `<span>🎯 ${attackType}</span>`;
    }
    if (alert.session_id) {
        metaHTML += `<span>📁 Session: <span style="font-family: var(--font-mono);">${escapeHTML(alert.session_id)}</span></span>`;
    }

    // Score candor strictly applied
    if (isForecasting && alert.model_decision_score !== null && alert.model_decision_score !== undefined) {
        const scoreFormatted = formatScorePercent(alert.model_decision_score);
        metaHTML += `<span>📊 Decision Score (Tree Votes): <strong>${scoreFormatted}</strong> (&theta;=0.12)</span>`;
        metaHTML += `<span>🔮 Horizon: W(t+1) Lookahead</span>`;
    } else if (!isForecasting && attackType) {
        metaHTML += `<span>🛡️ Observed Flow Threat</span>`;
    }

    return `
    <div class="${cardClass}" id="alert-card-${alertId}">
        <div class="alert-card-header">
            <div class="alert-header-left">
                ${unreadDot}
                ${getSeverityBadgeHTML(severity)}
                ${getSubsystemBadgeHTML(sub)}
                <h4 class="alert-title-text">${title}</h4>
            </div>
            <div class="alert-card-actions">
                ${markReadBtn}
                ${inspectBtn}
                ${deleteBtn}
            </div>
        </div>
        <div class="alert-card-body">
            <p class="alert-description-text">${desc}</p>
        </div>
        <div class="alert-card-meta">
            ${metaHTML}
        </div>
    </div>
    `.trim();
}

// =============================================================================
// Alerts Controller Class
// =============================================================================

class AlertsController {
    constructor() {
        this.page = 1;
        this.limit = 20;
        this.status = "ALL";
        this.severity = "ALL";
        this.subsystem = "ALL";
        this.searchTerm = "";
        this.totalRecords = 0;
        this.totalPages = 1;
        this.unreadCount = 0;
        this.records = [];
        this.filteredRecords = [];
        this.selectedAlert = null;
        this.alertToDelete = null;
        this.searchDebounceTimer = null;
        this.isLoading = false;
    }

    /**
     * Initializes DOM bindings and loads initial data.
     */
    init() {
        this.bindElements();
        this.bindEvents();
        this.loadSummaryMetrics();
        this.loadAlerts();
    }

    /**
     * Caches frequently accessed DOM elements.
     */
    bindElements() {
        this.elSearchInput = document.getElementById("alerts-search-input");
        this.elFilterStatus = document.getElementById("filter-status");
        this.elFilterSeverity = document.getElementById("filter-severity");
        this.elFilterSubsystem = document.getElementById("filter-subsystem");
        this.elSelectLimit = document.getElementById("select-limit");
        this.elBtnRefresh = document.getElementById("btn-refresh-alerts");
        this.elBtnMarkAllRead = document.getElementById("btn-mark-all-read");
        this.elBtnRetry = document.getElementById("btn-alerts-retry");

        this.elLoadingBox = document.getElementById("alerts-loading-box");
        this.elErrorBanner = document.getElementById("alerts-error-banner");
        this.elErrorMessage = document.getElementById("alerts-error-message");
        this.elEmptyBox = document.getElementById("alerts-empty-box");
        this.elListContainer = document.getElementById("alerts-list-container");

        this.elPaginationBar = document.getElementById("alerts-pagination-bar");
        this.elPaginationInfo = document.getElementById("alerts-pagination-info");
        this.elPageIndicator = document.getElementById("alerts-page-indicator");
        this.elBtnPrev = document.getElementById("btn-alerts-prev");
        this.elBtnNext = document.getElementById("btn-alerts-next");

        // KPI summary counters
        this.elKpiTotal = document.getElementById("summary-total-alerts");
        this.elKpiUnread = document.getElementById("summary-unread-alerts");
        this.elKpiCritical = document.getElementById("summary-critical-alerts");
        this.elKpiWarning = document.getElementById("summary-warning-alerts");

        // Modals
        this.elDetailModal = document.getElementById("alert-detail-modal");
        this.elDeleteModal = document.getElementById("alert-delete-modal");
    }

    /**
     * Attaches event listeners to interactive controls.
     */
    bindEvents() {
        // Search input with 250ms debounce
        if (this.elSearchInput) {
            this.elSearchInput.addEventListener("input", (e) => {
                clearTimeout(this.searchDebounceTimer);
                this.searchDebounceTimer = setTimeout(() => {
                    this.searchTerm = e.target.value.trim();
                    this.applyFilterAndRender();
                }, 250);
            });
        }

        // Status filter
        if (this.elFilterStatus) {
            this.elFilterStatus.addEventListener("change", (e) => {
                this.status = e.target.value;
                this.page = 1;
                this.loadAlerts();
            });
        }

        // Severity filter
        if (this.elFilterSeverity) {
            this.elFilterSeverity.addEventListener("change", (e) => {
                this.severity = e.target.value;
                this.page = 1;
                this.loadAlerts();
            });
        }

        // Subsystem filter
        if (this.elFilterSubsystem) {
            this.elFilterSubsystem.addEventListener("change", (e) => {
                this.subsystem = e.target.value;
                this.page = 1;
                this.loadAlerts();
            });
        }

        // Limit change
        if (this.elSelectLimit) {
            this.elSelectLimit.addEventListener("change", (e) => {
                this.limit = parseInt(e.target.value, 10) || 20;
                this.page = 1;
                this.loadAlerts();
            });
        }

        // Refresh button
        if (this.elBtnRefresh) {
            this.elBtnRefresh.addEventListener("click", () => {
                this.loadSummaryMetrics();
                this.loadAlerts();
            });
        }

        // Retry button
        if (this.elBtnRetry) {
            this.elBtnRetry.addEventListener("click", () => {
                this.loadAlerts();
            });
        }

        // Mark all read button
        if (this.elBtnMarkAllRead) {
            this.elBtnMarkAllRead.addEventListener("click", () => {
                this.markAllAlertsRead();
            });
        }

        // Pagination buttons
        if (this.elBtnPrev) {
            this.elBtnPrev.addEventListener("click", () => {
                if (this.page > 1) {
                    this.page -= 1;
                    this.loadAlerts();
                }
            });
        }

        if (this.elBtnNext) {
            this.elBtnNext.addEventListener("click", () => {
                if (this.page < this.totalPages) {
                    this.page += 1;
                    this.loadAlerts();
                }
            });
        }

        // Delegated clicks inside list container
        if (this.elListContainer) {
            this.elListContainer.addEventListener("click", (e) => {
                const markReadBtn = e.target.closest(".btn-mark-read");
                if (markReadBtn) {
                    const alertId = markReadBtn.dataset.id;
                    this.markAlertRead(alertId);
                    return;
                }

                const inspectBtn = e.target.closest(".btn-inspect-alert");
                if (inspectBtn) {
                    const alertId = inspectBtn.dataset.id;
                    const alert = this.records.find(r => (r.alert_id || `legacy_${r.id}`) === alertId);
                    if (alert) this.openDetailModal(alert);
                    return;
                }

                const deleteBtn = e.target.closest(".btn-delete-alert");
                if (deleteBtn) {
                    const alertId = deleteBtn.dataset.id;
                    this.openDeleteModal(alertId);
                    return;
                }

                // If clicking card itself (excluding buttons), inspect
                const card = e.target.closest(".alert-item-card");
                if (card && !e.target.closest("button")) {
                    const idAttr = card.id ? card.id.replace("alert-card-", "") : null;
                    if (idAttr) {
                        const alert = this.records.find(r => (r.alert_id || `legacy_${r.id}`) === idAttr);
                        if (alert) this.openDetailModal(alert);
                    }
                }
            });
        }

        // Modal event bindings
        this.bindModalEvents();
    }

    /**
     * Binds close and action events for inspection and delete modals.
     */
    bindModalEvents() {
        // Detail modal close
        const detailCloseX = document.getElementById("btn-modal-close-x");
        const detailCloseBtn = document.getElementById("btn-modal-close");
        if (detailCloseX) detailCloseX.addEventListener("click", () => this.closeDetailModal());
        if (detailCloseBtn) detailCloseBtn.addEventListener("click", () => this.closeDetailModal());

        // Detail modal mark read
        const detailMarkReadBtn = document.getElementById("btn-modal-mark-read");
        if (detailMarkReadBtn) {
            detailMarkReadBtn.addEventListener("click", () => {
                if (this.selectedAlert) {
                    const alertId = this.selectedAlert.alert_id || `legacy_${this.selectedAlert.id}`;
                    this.markAlertRead(alertId);
                    detailMarkReadBtn.style.display = "none";
                }
            });
        }

        // Delete modal cancel & close
        const deleteCloseX = document.getElementById("btn-close-delete-modal-x");
        const deleteCancelBtn = document.getElementById("btn-cancel-delete-alert");
        const deleteConfirmBtn = document.getElementById("btn-confirm-delete-alert");
        if (deleteCloseX) deleteCloseX.addEventListener("click", () => this.closeDeleteModal());
        if (deleteCancelBtn) deleteCancelBtn.addEventListener("click", () => this.closeDeleteModal());
        if (deleteConfirmBtn) deleteConfirmBtn.addEventListener("click", () => this.confirmDeleteAlert());

        // Close on ESC key or backdrop click
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                this.closeDetailModal();
                this.closeDeleteModal();
            }
        });

        if (this.elDetailModal) {
            this.elDetailModal.addEventListener("click", (e) => {
                if (e.target === this.elDetailModal) this.closeDetailModal();
            });
        }

        if (this.elDeleteModal) {
            this.elDeleteModal.addEventListener("click", (e) => {
                if (e.target === this.elDeleteModal) this.closeDeleteModal();
            });
        }
    }

    /**
     * Loads unread counts across severities for KPI cards and navigation badge.
     */
    async loadSummaryMetrics() {
        try {
            const resp = await fetch("/api/alerts/unread-count");
            if (!resp.ok) return;
            const data = await resp.json();
            if (data.status === "success") {
                if (this.elKpiUnread) this.elKpiUnread.textContent = Number(data.unread_count || 0).toLocaleString();
                if (this.elKpiCritical) this.elKpiCritical.textContent = Number(data.critical_unread || 0).toLocaleString();
                if (this.elKpiWarning) this.elKpiWarning.textContent = Number(data.warning_unread || 0).toLocaleString();

                // Synchronize global navigation badge
                if (typeof window.updateGlobalAlertBadges === "function") {
                    window.updateGlobalAlertBadges(data.unread_count || 0, data.critical_unread || 0);
                }
            }
        } catch (err) {
            console.warn("Failed to load alert summary metrics:", err);
        }
    }

    /**
     * Fetches paginated alert records matching active filters.
     */
    async loadAlerts() {
        if (this.isLoading) return;
        this.isLoading = true;

        if (this.elLoadingBox) this.elLoadingBox.style.display = "block";
        if (this.elErrorBanner) this.elErrorBanner.style.display = "none";
        if (this.elEmptyBox) this.elEmptyBox.style.display = "none";
        if (this.elListContainer) this.elListContainer.innerHTML = "";
        if (this.elPaginationBar) this.elPaginationBar.style.display = "none";

        const params = new URLSearchParams({
            page: String(this.page),
            limit: String(this.limit),
            status: this.status,
            severity: this.severity,
            subsystem: this.subsystem
        });

        try {
            const resp = await fetch(`/api/alerts?${params.toString()}`);
            if (!resp.ok) {
                const errJson = await resp.json().catch(() => ({}));
                throw new Error(errJson.message || `HTTP ${resp.status} - Failed to load alerts.`);
            }

            const data = await resp.json();
            if (data.status !== "success") {
                throw new Error(data.message || "Failed to load alerts from backend.");
            }

            this.records = Array.isArray(data.records) ? data.records : [];
            this.totalRecords = Number(data.total_records) || 0;
            this.totalPages = Number(data.total_pages) || 1;
            this.unreadCount = Number(data.unread_count) || 0;

            // Update Total KPI
            if (this.status === "ALL" && this.severity === "ALL" && this.subsystem === "ALL") {
                if (this.elKpiTotal) this.elKpiTotal.textContent = this.totalRecords.toLocaleString();
            }

            this.applyFilterAndRender();
        } catch (err) {
            console.error("Alert load error:", err);
            if (this.elErrorMessage) this.elErrorMessage.textContent = err.message || "Failed to query alerts database.";
            if (this.elErrorBanner) this.elErrorBanner.style.display = "flex";
        } finally {
            this.isLoading = false;
            if (this.elLoadingBox) this.elLoadingBox.style.display = "none";
        }
    }

    /**
     * Filters current records by client-side search query and renders.
     */
    applyFilterAndRender() {
        this.filteredRecords = filterAlertsClientSide(this.records, this.searchTerm);

        if (this.filteredRecords.length === 0) {
            if (this.elEmptyBox) this.elEmptyBox.style.display = "block";
            if (this.elListContainer) this.elListContainer.innerHTML = "";
            if (this.elPaginationBar) this.elPaginationBar.style.display = "none";
            return;
        }

        if (this.elEmptyBox) this.elEmptyBox.style.display = "none";

        // Render alert cards
        const html = this.filteredRecords.map(alert => renderAlertItemHTML(alert)).join("\n");
        if (this.elListContainer) {
            this.elListContainer.innerHTML = html;
        }

        // Update pagination bar
        this.updatePaginationUI();
    }

    /**
     * Updates pagination info labels and button states.
     */
    updatePaginationUI() {
        if (!this.elPaginationBar) return;
        this.elPaginationBar.style.display = "flex";

        const slice = calculatePaginationSlice(this.page, this.limit, this.totalRecords);

        if (this.elPaginationInfo) {
            this.elPaginationInfo.textContent = `Showing ${slice.startIndex}-${slice.endIndex} of ${slice.totalRecords} alerts`;
        }
        if (this.elPageIndicator) {
            this.elPageIndicator.textContent = `Page ${slice.page} of ${slice.totalPages}`;
        }
        if (this.elBtnPrev) {
            this.elBtnPrev.disabled = this.page <= 1;
        }
        if (this.elBtnNext) {
            this.elBtnNext.disabled = this.page >= this.totalPages;
        }
    }

    /**
     * Displays detail modal for the specified alert.
     * @param {object} alert - Alert record object
     */
    openDetailModal(alert) {
        if (!alert) return;
        this.selectedAlert = alert;

        const modalSevBadge = document.getElementById("detail-modal-severity-badge");
        const modalSubBadge = document.getElementById("detail-modal-subsystem-badge");
        const modalTitle = document.getElementById("detail-modal-alert-title");
        const modalDesc = document.getElementById("detail-modal-description");
        const modalId = document.getElementById("detail-modal-id");
        const modalTs = document.getElementById("detail-modal-timestamp");
        const modalSub = document.getElementById("detail-modal-subsystem");
        const modalAtk = document.getElementById("detail-modal-attack-type");
        const modalSid = document.getElementById("detail-modal-session-id");
        const modalRule = document.getElementById("detail-modal-rule-code");
        const modalScore = document.getElementById("detail-modal-score");
        const modalTh = document.getElementById("detail-modal-threshold");
        const modalRead = document.getElementById("detail-modal-read-status");
        const modalResolved = document.getElementById("detail-modal-resolved-status");
        const modalMarkReadBtn = document.getElementById("btn-modal-mark-read");

        if (modalSevBadge) modalSevBadge.innerHTML = getSeverityBadgeHTML(alert.severity);
        if (modalSubBadge) modalSubBadge.innerHTML = getSubsystemBadgeHTML(alert.source_subsystem);
        if (modalTitle) modalTitle.textContent = alert.title || "Alert Detail";
        if (modalDesc) modalDesc.textContent = alert.description || "No description provided.";
        if (modalId) modalId.textContent = alert.alert_id || `legacy_${alert.id}`;
        if (modalTs) modalTs.textContent = formatTimestamp(alert.timestamp);
        if (modalSub) modalSub.textContent = alert.source_subsystem || "SYSTEM";
        if (modalAtk) modalAtk.textContent = alert.attack_type || "N/A";
        if (modalSid) modalSid.textContent = alert.session_id || "None";
        if (modalRule) modalRule.textContent = alert.alert_type || "GENERIC";

        // Score candor & subsystem threshold accuracy
        if (modalScore) {
            const sub = String(alert.source_subsystem || "").toUpperCase();
            if (sub === "FORECASTING" && alert.model_decision_score !== null && alert.model_decision_score !== undefined) {
                modalScore.textContent = `${formatScorePercent(alert.model_decision_score)} (Uncalibrated RF Tree Votes)`;
            } else if (sub === "DETECTION") {
                modalScore.textContent = "N/A (Flow Classification)";
            } else if (alert.model_decision_score !== null && alert.model_decision_score !== undefined) {
                modalScore.textContent = `${formatScorePercent(alert.model_decision_score)} (Uncalibrated RF Tree Votes)`;
            } else {
                modalScore.textContent = "N/A";
            }
        }
        if (modalTh) {
            modalTh.textContent = formatAlertThreshold(alert);
        }

        if (modalRead) {
            modalRead.textContent = alert.is_read ? "Read / Acknowledged" : "Unread";
            modalRead.style.color = alert.is_read ? "var(--text-muted)" : "var(--accent-amber)";
        }

        if (modalResolved) {
            modalResolved.textContent = alert.resolved ? "Resolved" : "Active / Unresolved";
        }

        // Toggle Mark as Read button
        if (modalMarkReadBtn) {
            modalMarkReadBtn.style.display = alert.is_read ? "none" : "inline-block";
        }

        if (this.elDetailModal) {
            this.elDetailModal.style.display = "flex";
        }
    }

    /**
     * Closes the detail inspection modal.
     */
    closeDetailModal() {
        if (this.elDetailModal) {
            this.elDetailModal.style.display = "none";
        }
        this.selectedAlert = null;
    }

    /**
     * Marks an alert as read via PATCH /api/alerts/<id>/read.
     * @param {string} alertId - Target alert ID
     */
    async markAlertRead(alertId) {
        if (!alertId) return;

        try {
            const resp = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/read`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" }
            });

            if (!resp.ok) {
                const errData = await resp.json().catch(() => ({}));
                throw new Error(errData.message || "Failed to mark alert as read.");
            }

            // Update local records
            const alert = this.records.find(r => (r.alert_id || `legacy_${r.id}`) === alertId);
            if (alert) {
                alert.is_read = 1;
            }

            // Re-render list and reload metrics
            this.applyFilterAndRender();
            this.loadSummaryMetrics();

            // Refresh global badges
            if (typeof window.fetchGlobalUnreadAlertsCount === "function") {
                window.fetchGlobalUnreadAlertsCount();
            }
        } catch (err) {
            console.error("Failed to mark alert read:", err);
            alert(`Could not mark alert read: ${err.message}`);
        }
    }

    /**
     * Marks all matching alerts as read via POST /api/alerts/mark-all-read.
     */
    async markAllAlertsRead() {
        const confirmMsg = "Mark all unread security alerts as read?";
        if (!window.confirm(confirmMsg)) return;

        try {
            const payload = {};
            if (this.subsystem && this.subsystem !== "ALL") {
                payload.subsystem = this.subsystem;
            }

            const resp = await fetch("/api/alerts/mark-all-read", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });

            if (!resp.ok) {
                const errData = await resp.json().catch(() => ({}));
                throw new Error(errData.message || "Failed to mark all alerts as read.");
            }

            // Reload metrics and current page
            await this.loadSummaryMetrics();
            await this.loadAlerts();

            if (typeof window.fetchGlobalUnreadAlertsCount === "function") {
                window.fetchGlobalUnreadAlertsCount();
            }
        } catch (err) {
            console.error("Failed to mark all alerts read:", err);
            alert(`Failed to mark all alerts read: ${err.message}`);
        }
    }

    /**
     * Opens delete confirmation modal for the given alert ID.
     * @param {string} alertId - Target alert ID
     */
    openDeleteModal(alertId) {
        if (!alertId) return;
        this.alertToDelete = alertId;

        const msgEl = document.getElementById("delete-alert-message");
        if (msgEl) {
            msgEl.textContent = `Are you sure you want to permanently delete alert '${alertId}'? This record will be purged from SQLite.`;
        }

        if (this.elDeleteModal) {
            this.elDeleteModal.style.display = "flex";
        }
    }

    /**
     * Closes the delete confirmation modal.
     */
    closeDeleteModal() {
        if (this.elDeleteModal) {
            this.elDeleteModal.style.display = "none";
        }
        this.alertToDelete = null;
    }

    /**
     * Confirms and executes permanent deletion via DELETE /api/alerts/<id>.
     */
    async confirmDeleteAlert() {
        if (!this.alertToDelete) return;
        const alertId = this.alertToDelete;

        const confirmBtn = document.getElementById("btn-confirm-delete-alert");
        if (confirmBtn) {
            confirmBtn.disabled = true;
            confirmBtn.textContent = "Deleting...";
        }

        try {
            const resp = await fetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
                method: "DELETE"
            });

            if (!resp.ok) {
                const errData = await resp.json().catch(() => ({}));
                throw new Error(errData.message || `Failed to delete alert ${alertId}`);
            }

            this.closeDeleteModal();

            // Refresh data
            await this.loadSummaryMetrics();
            await this.loadAlerts();

            if (typeof window.fetchGlobalUnreadAlertsCount === "function") {
                window.fetchGlobalUnreadAlertsCount();
            }
        } catch (err) {
            console.error("Delete alert error:", err);
            alert(`Failed to delete alert: ${err.message}`);
        } finally {
            if (confirmBtn) {
                confirmBtn.disabled = false;
                confirmBtn.textContent = "Delete Alert";
            }
        }
    }
}

// Auto-instantiate when running in browser DOM
if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
        const controller = new AlertsController();
        controller.init();
        window.alertsController = controller;
    });
}

// Export for Node.js unit testing
if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        escapeHTML,
        formatTimestamp,
        formatScorePercent,
        formatAlertThreshold,
        getSeverityBadgeHTML,
        getSubsystemBadgeHTML,
        getStatusBadgeHTML,
        calculatePaginationSlice,
        filterAlertsClientSide,
        parseAlertsSummary,
        renderAlertItemHTML,
        AlertsController
    };
}
