/**
 * ==============================================================================
 * AI-Based Network Attack Forecasting - Core Application UI
 * Handles responsive sidebar drawer, backdrop, and navigation states.
 * ==============================================================================
 */

document.addEventListener("DOMContentLoaded", () => {
    initNavigationDrawer();
    syncActiveNavigation();
    fetchGlobalUnreadAlertsCount();
});

/**
 * Initializes mobile responsive sidebar drawer interactions.
 */
function initNavigationDrawer() {
    const hamburgerBtn = document.getElementById("hamburger-btn");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");

    if (!hamburgerBtn || !sidebar || !backdrop) {
        return;
    }

    function openSidebar() {
        sidebar.classList.add("open");
        backdrop.classList.add("active");
        document.body.style.overflow = "hidden"; // Prevent background scrolling
    }

    function closeSidebar() {
        sidebar.classList.remove("open");
        backdrop.classList.remove("active");
        document.body.style.overflow = "";
    }

    // Toggle on hamburger click
    hamburgerBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (sidebar.classList.contains("open")) {
            closeSidebar();
        } else {
            openSidebar();
        }
    });

    // Close when clicking outside on backdrop
    backdrop.addEventListener("click", () => {
        closeSidebar();
    });

    // Close when pressing Escape key
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && sidebar.classList.contains("open")) {
            closeSidebar();
        }
    });

    // Close drawer when clicking a navigation link on mobile
    const navLinks = sidebar.querySelectorAll(".nav-item");
    navLinks.forEach((link) => {
        link.addEventListener("click", () => {
            if (window.innerWidth < 992) {
                closeSidebar();
            }
        });
    });
}

/**
 * Synchronizes client-side navigation active state with current window.location.pathname.
 */
function syncActiveNavigation() {
    const currentPath = window.location.pathname;
    const navLinks = document.querySelectorAll(".sidebar-nav .nav-item");

    navLinks.forEach((link) => {
        const href = link.getAttribute("href");
        if (href === currentPath) {
            link.classList.add("active");
        } else if (href !== "/" && currentPath.startsWith(href)) {
            link.classList.add("active");
        }
    });
}

/**
 * Refreshes unread alerts count across the application sidebar and top bar badges.
 */
async function fetchGlobalUnreadAlertsCount() {
    try {
        const resp = await fetch("/api/alerts/unread-count");
        if (!resp.ok) return;
        const data = await resp.json();
        if (data && data.status === "success") {
            const count = parseInt(data.unread_count, 10) || 0;
            const critical = parseInt(data.critical_unread, 10) || 0;
            updateGlobalAlertBadges(count, critical);
        }
    } catch (e) {
        // Non-blocking background telemetry check
    }
}

/**
 * Updates DOM badge elements across top bar and sidebar navigation.
 */
function updateGlobalAlertBadges(count, criticalCount = 0) {
    const navBadge = document.getElementById("alerts-nav-badge");
    const topBadge = document.getElementById("top-bar-alert-badge");

    [navBadge, topBadge].forEach((badge) => {
        if (!badge) return;
        if (count > 0) {
            badge.textContent = count > 99 ? "99+" : String(count);
            badge.style.display = "inline-flex";
            if (criticalCount > 0) {
                badge.classList.add("badge-critical");
            } else {
                badge.classList.remove("badge-critical");
            }
        } else {
            badge.textContent = "0";
            badge.style.display = "none";
        }
    });
}

if (typeof window !== "undefined") {
    window.fetchGlobalUnreadAlertsCount = fetchGlobalUnreadAlertsCount;
    window.updateGlobalAlertBadges = updateGlobalAlertBadges;
}
