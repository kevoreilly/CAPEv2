/**
 * CAPEv2 Core UI Helpers (vanilla JS, zero jQuery dependency)
 * - Dark / Light theme toggle synchronized with Bootstrap 5.3 [data-bs-theme] & DataTables
 * - Declarative [data-copy] clipboard buttons with toast feedback
 * - Bootstrap tooltip/popover init (including HTMX-swapped fragments)
 * - Mobile navbar auto-close & scrollable tab centering
 */
(function () {
    "use strict";

    const THEME_KEY = "cape-theme";

    function getTheme() {
        return document.documentElement.getAttribute("data-bs-theme") === "light" ? "light" : "dark";
    }

    function syncThemeToggle(theme) {
        const btn = document.getElementById("cape-theme-toggle");
        if (!btn) return;
        const icon = btn.querySelector("i");
        const label = btn.querySelector(".cape-theme-label");
        const isDark = theme === "dark";
        if (icon) {
            icon.className = isDark ? "fas fa-sun" : "fas fa-moon";
        }
        if (label) {
            label.textContent = isDark ? "Light theme" : "Dark theme";
        }
        const title = isDark ? "Switch to light theme" : "Switch to dark theme";
        btn.setAttribute("aria-label", title);
        btn.setAttribute("title", title);
        btn.setAttribute("aria-pressed", String(!isDark));
    }

    function applyTheme(theme, persist) {
        const next = theme === "light" ? "light" : "dark";
        document.documentElement.setAttribute("data-bs-theme", next);
        document.documentElement.classList.toggle("datatable-dark", next === "dark");
        if (persist) {
            try {
                localStorage.setItem(THEME_KEY, next);
            } catch {
                // Ignore storage errors in restricted browser contexts.
            }
        }
        syncThemeToggle(next);
        document.dispatchEvent(new CustomEvent("cape:themechange", { detail: { theme: next } }));
    }

    function showToast(message, iconClass) {
        const container = document.getElementById("cape-toast-container");
        if (!container) return;
        const el = document.createElement("div");
        el.className = "cape-toast";
        if (iconClass) {
            const icon = document.createElement("i");
            icon.className = iconClass;
            el.appendChild(icon);
        }
        const text = document.createElement("span");
        text.textContent = message;
        el.appendChild(text);
        container.appendChild(el);
        requestAnimationFrame(() => el.classList.add("show"));
        setTimeout(() => {
            el.classList.remove("show");
            setTimeout(() => el.remove(), 180);
        }, 2200);
    }

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        }
        return new Promise((resolve, reject) => {
            const area = document.createElement("textarea");
            area.value = text;
            area.setAttribute("readonly", "");
            area.style.position = "fixed";
            area.style.opacity = "0";
            document.body.appendChild(area);
            area.select();
            try {
                const ok = document.execCommand("copy");
                document.body.removeChild(area);
                ok ? resolve() : reject(new Error("execCommand copy failed"));
            } catch (err) {
                document.body.removeChild(area);
                reject(err);
            }
        });
    }

    function initBootstrapOverlays(root) {
        if (typeof bootstrap === "undefined") return;
        const scope = root || document;
        scope.querySelectorAll('[data-bs-toggle="tooltip"]').forEach((el) => {
            bootstrap.Tooltip.getOrCreateInstance(el);
        });
        scope.querySelectorAll('[data-bs-toggle="popover"]').forEach((el) => {
            bootstrap.Popover.getOrCreateInstance(el);
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        syncThemeToggle(getTheme());
        initBootstrapOverlays(document);

        // Theme toggle click handler
        const themeBtn = document.getElementById("cape-theme-toggle");
        if (themeBtn) {
            themeBtn.addEventListener("click", function () {
                applyTheme(getTheme() === "dark" ? "light" : "dark", true);
            });
        }

        // Mobile navbar: close collapsed menu on outside click or non-dropdown item click
        const navbarCollapse = document.getElementById("capeNavbar");
        if (navbarCollapse && typeof bootstrap !== "undefined") {
            document.addEventListener("click", function (e) {
                if (navbarCollapse.classList.contains("show") && !e.target.closest(".navbar")) {
                    bootstrap.Collapse.getOrCreateInstance(navbarCollapse).hide();
                }
            });
            navbarCollapse.addEventListener("click", function (e) {
                if (
                    navbarCollapse.classList.contains("show") &&
                    window.innerWidth < 1200 &&
                    e.target.closest(".nav-link:not(.dropdown-toggle), .dropdown-item")
                ) {
                    bootstrap.Collapse.getOrCreateInstance(navbarCollapse).hide();
                }
            });
        }

        // Mobile tabs: keep active pill/tab centered inside horizontally scrollable bars
        document.addEventListener("shown.bs.tab", function (e) {
            if (
                window.innerWidth < 768 &&
                e.target &&
                e.target.matches(".nav-tabs .nav-link, .nav-pills .nav-link") &&
                typeof e.target.scrollIntoView === "function"
            ) {
                e.target.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
            }
        });

        // Delegated click handler for declarative [data-copy] buttons
        document.addEventListener("click", function (e) {
            const btn = e.target.closest("[data-copy], [data-copy-target]");
            if (!btn) return;
            e.preventDefault();
            let value = btn.getAttribute("data-copy");
            if (!value) {
                const targetSel = btn.getAttribute("data-copy-target");
                const targetEl = targetSel ? document.querySelector(targetSel) : null;
                value = targetEl ? targetEl.textContent.trim() : "";
            }
            if (!value) return;

            copyText(value)
                .then(() => {
                    const icon = btn.querySelector("i");
                    const origClass = icon ? icon.className : "";
                    btn.classList.add("is-copied");
                    if (icon) icon.className = "fas fa-check";
                    showToast(btn.getAttribute("data-copy-label") || "Copied to clipboard", "fas fa-check text-success");
                    setTimeout(() => {
                        btn.classList.remove("is-copied");
                        if (icon && origClass) icon.className = origClass;
                    }, 1500);
                })
                .catch(() => {
                    showToast("Unable to copy to clipboard", "fas fa-exclamation-triangle text-warning");
                });
        });
    });

    // Re-initialize tooltips/popovers on HTMX swaps
    document.addEventListener("htmx:afterSwap", function (e) {
        if (e.detail && e.detail.target) {
            initBootstrapOverlays(e.detail.target);
        }
    });

    window.CapeUI = {
        getTheme: getTheme,
        setTheme: function (theme) {
            applyTheme(theme, true);
        },
        toast: showToast,
        copy: copyText,
    };
})();
