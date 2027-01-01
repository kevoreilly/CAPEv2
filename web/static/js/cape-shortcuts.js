/**
 * CAPEv2 Global Keyboard Shortcuts & Command Palette (Ctrl+K / Cmd+K)
 * Enhances analyst workflow with keyboard navigation and quick-jump search.
 */

(function () {
    "use strict";

    let cmdkActiveIndex = 0;

    function buildCommandItems(rawQuery) {
        const q = (rawQuery || "").trim();
        const qLower = q.toLowerCase();
        const items = [];

        // Direct task ID jump if query is numeric or "#1234"
        const idMatch = q.match(/^#?(\d+)$/);
        if (idMatch) {
            const tid = idMatch[1];
            items.push({
                group: "Jump",
                label: "Open Analysis Report #" + tid,
                hint: "/analysis/" + tid + "/",
                icon: "fas fa-file-alt text-info",
                run: () => { window.location.href = "/analysis/" + tid + "/"; },
            });
            items.push({
                group: "Jump",
                label: "Open Submission Status #" + tid,
                hint: "/submit/status/" + tid + "/",
                icon: "fas fa-microscope text-warning",
                run: () => { window.location.href = "/submit/status/" + tid + "/"; },
            });
        }

        // Direct search action when query is non-empty
        if (q) {
            items.push({
                group: "Search",
                label: 'Search analyses for "' + q + '"',
                hint: "Enter",
                icon: "fas fa-search text-info",
                run: () => { window.location.href = "/analysis/search/?search=" + encodeURIComponent(q); },
            });
        }

        // Report tabs (when currently on a report page)
        const reportTabs = document.querySelectorAll("#reportTabs .nav-link");
        reportTabs.forEach((tab, idx) => {
            const title = tab.textContent.replace(/\s+/g, " ").trim();
            if (!qLower || title.toLowerCase().includes(qLower)) {
                items.push({
                    group: "Report Tabs",
                    label: "Switch to " + title,
                    hint: idx < 9 ? "Alt+" + (idx + 1) : "",
                    icon: "fas fa-columns text-primary",
                    run: () => { tab.click(); },
                });
            }
        });

        // Navigation & UI actions
        const actions = [
            { group: "Navigation", label: "Dashboard", hint: "/", icon: "fas fa-tachometer-alt", url: "/dashboard/" },
            { group: "Navigation", label: "Recent Analyses", hint: "/analysis/", icon: "fas fa-list", url: "/analysis/" },
            { group: "Navigation", label: "Submit Sample", hint: "/submit/", icon: "fas fa-upload", url: "/submit/" },
            { group: "Navigation", label: "Pending Queue", hint: "/analysis/pending/", icon: "fas fa-clock", url: "/analysis/pending/" },
            { group: "Navigation", label: "Advanced Search", hint: "/analysis/search/", icon: "fas fa-search", url: "/analysis/search/" },
            { group: "Navigation", label: "Statistics (7d)", hint: "/statistics/7/", icon: "fas fa-chart-area", url: "/statistics/7/" },
            { group: "Navigation", label: "API v2 Documentation", hint: "/apiv2/", icon: "fas fa-code", url: "/apiv2/" },
            {
                group: "Workspace",
                label: "Toggle Dark / Light Theme",
                hint: "Theme",
                icon: "fas fa-adjust text-warning",
                run: () => {
                    const btn = document.getElementById("cape-theme-toggle");
                    if (btn) btn.click();
                },
            },
        ];

        actions.forEach((act) => {
            if (!qLower || act.label.toLowerCase().includes(qLower) || act.group.toLowerCase().includes(qLower)) {
                items.push({
                    group: act.group,
                    label: act.label,
                    hint: act.hint,
                    icon: act.icon,
                    run: act.run || (() => { window.location.href = act.url; }),
                });
            }
        });

        return items;
    }

    function renderCommandPalette(query) {
        const listEl = document.getElementById("cape-cmdk-list");
        if (!listEl) return [];
        const items = buildCommandItems(query);
        cmdkActiveIndex = 0;
        listEl.innerHTML = "";

        if (!items.length) {
            const empty = document.createElement("div");
            empty.className = "p-4 text-center text-body-secondary small";
            empty.textContent = "No matching commands.";
            listEl.appendChild(empty);
            return items;
        }

        let lastGroup = null;
        items.forEach((item, idx) => {
            if (item.group !== lastGroup) {
                lastGroup = item.group;
                const grp = document.createElement("div");
                grp.className = "cape-cmdk-group";
                grp.textContent = item.group;
                listEl.appendChild(grp);
            }
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "cape-cmdk-item" + (idx === 0 ? " is-active" : "");
            btn.dataset.cmdkIdx = String(idx);

            const left = document.createElement("span");
            left.className = "d-flex align-items-center gap-2 text-truncate";
            const ico = document.createElement("i");
            ico.className = item.icon;
            ico.style.width = "16px";
            ico.style.textAlign = "center";
            const txt = document.createElement("span");
            txt.textContent = item.label;
            left.appendChild(ico);
            left.appendChild(txt);
            btn.appendChild(left);

            if (item.hint) {
                const hint = document.createElement("kbd");
                hint.textContent = item.hint;
                btn.appendChild(hint);
            }

            btn.addEventListener("click", () => {
                const modalEl = document.getElementById("capeCommandPalette");
                if (modalEl && typeof bootstrap !== "undefined") {
                    bootstrap.Modal.getOrCreateInstance(modalEl).hide();
                }
                item.run();
            });
            listEl.appendChild(btn);
        });

        listEl._items = items;
        return items;
    }

    function openCommandPalette() {
        const modalEl = document.getElementById("capeCommandPalette");
        const inputEl = document.getElementById("cape-cmdk-input");
        if (!modalEl || !inputEl || typeof bootstrap === "undefined") return;
        inputEl.value = "";
        renderCommandPalette("");
        const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
        modal.show();
        modalEl.addEventListener("shown.bs.modal", () => inputEl.focus(), { once: true });
    }

    document.addEventListener("DOMContentLoaded", function () {
        const inputEl = document.getElementById("cape-cmdk-input");
        const listEl = document.getElementById("cape-cmdk-list");
        if (inputEl && listEl) {
            inputEl.addEventListener("input", function () {
                renderCommandPalette(inputEl.value);
            });
            inputEl.addEventListener("keydown", function (e) {
                const buttons = listEl.querySelectorAll(".cape-cmdk-item");
                if (!buttons.length) return;
                if (e.key === "ArrowDown") {
                    e.preventDefault();
                    buttons[cmdkActiveIndex].classList.remove("is-active");
                    cmdkActiveIndex = (cmdkActiveIndex + 1) % buttons.length;
                    buttons[cmdkActiveIndex].classList.add("is-active");
                    buttons[cmdkActiveIndex].scrollIntoView({ block: "nearest" });
                } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    buttons[cmdkActiveIndex].classList.remove("is-active");
                    cmdkActiveIndex = (cmdkActiveIndex - 1 + buttons.length) % buttons.length;
                    buttons[cmdkActiveIndex].classList.add("is-active");
                    buttons[cmdkActiveIndex].scrollIntoView({ block: "nearest" });
                } else if (e.key === "Enter") {
                    e.preventDefault();
                    buttons[cmdkActiveIndex].click();
                }
            });
        }
    });

    document.addEventListener("keydown", function (e) {
        // Ctrl+K / Cmd+K opens Command Palette even from inside inputs
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
            e.preventDefault();
            openCommandPalette();
            return;
        }

        const activeElement = document.activeElement;
        const isInput = activeElement && (
            activeElement.tagName === "INPUT" ||
            activeElement.tagName === "TEXTAREA" ||
            activeElement.tagName === "SELECT" ||
            activeElement.isContentEditable
        );

        if (isInput && e.key !== "Escape") {
            return;
        }

        switch (e.key) {
            case "/": {
                e.preventDefault();
                const searchBox = document.getElementById("page_search") || document.getElementById("form_search");
                if (searchBox) {
                    searchBox.focus();
                    searchBox.select();
                }
                break;
            }
            case "Escape": {
                if (isInput) activeElement.blur();
                document.querySelectorAll(".modal.show").forEach((m) => {
                    if (typeof bootstrap !== "undefined") {
                        bootstrap.Modal.getOrCreateInstance(m).hide();
                    }
                });
                break;
            }
            case "1": case "2": case "3": case "4": case "5": case "6": case "7": case "8": case "9": {
                if (e.altKey) {
                    e.preventDefault();
                    const tabIndex = parseInt(e.key, 10) - 1;
                    const tabs = document.querySelectorAll("#reportTabs .nav-link, #analysisTabs .nav-link");
                    if (tabs[tabIndex]) tabs[tabIndex].click();
                }
                break;
            }
            case "j":
                navigateList(1);
                break;
            case "k":
                navigateList(-1);
                break;
            case "o": {
                const activeRow = document.querySelector(".table-hover tbody tr.keyboard-active");
                if (activeRow) {
                    const link = activeRow.querySelector("a");
                    if (link) link.click();
                }
                break;
            }
            case "?": {
                const helpEl = document.getElementById("shortcutsHelpModal");
                if (helpEl && typeof bootstrap !== "undefined") {
                    bootstrap.Modal.getOrCreateInstance(helpEl).show();
                }
                break;
            }
        }
    });

    function navigateList(direction) {
        const rows = Array.from(document.querySelectorAll(".table-hover tbody tr, #diff-table tbody tr")).filter(
            (r) => r.offsetParent !== null
        );
        if (!rows.length) return;

        const currentIndex = rows.findIndex((r) => r.classList.contains("keyboard-active"));
        let nextIndex = currentIndex === -1 && direction === 1 ? 0 : currentIndex + direction;
        if (nextIndex < 0) nextIndex = 0;
        if (nextIndex >= rows.length) nextIndex = rows.length - 1;

        rows.forEach((r) => r.classList.remove("keyboard-active"));
        const nextRow = rows[nextIndex];
        nextRow.classList.add("keyboard-active");
        nextRow.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
})();
