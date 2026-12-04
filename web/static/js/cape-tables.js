// Table column controls: a gear next to the card's title (or at the right end of the header row) shows/hides
// columns and has "Reset" to restore the defaults, dragging a header reorders, dragging a header's right edge
// resizes. Choices are kept in the browser's localStorage.
// base.html loads this script when [editable_tables] is enabled in web.conf.
//
// Applies to every table whose header row has at least 3 <th> and whose body rows all have that many cells
// (no colspan/rowspan). data-cape-table="off" on a table or an ancestor opts out; data-cape-table="<name>"
// names the saved state, which otherwise is keyed by the header texts, so the same table on every report
// shares one setting. data-cape-table-menu="<selector>" on an ancestor puts the gear in the element that
// selector names. DataTables (already shipped for Tracee) is loaded on first use, and tables added later
// (htmx partials, scripts) are picked up as they appear.
(function () {
    const MIN_COLUMNS = 3;
    const MIN_WIDTH = 40;
    const base = (document.currentScript && document.currentScript.src ? document.currentScript.src : "").replace(
        /js\/cape-tables\.js.*$/,
        ""
    );
    const rejected = new WeakMap(); // table -> row count when it was last found ineligible
    const outsideMenus = new Map(); // column menu placed outside its table -> the table, to drop it once the table is gone
    let loading = null;
    let queued = false;

    function loadDataTables() {
        if (!loading) {
            const cssHref = base + "css/cape-tables.css";
            if (!document.querySelector('link[rel="stylesheet"][href="' + cssHref + '"]')) {
                const css = document.createElement("link"); // imports datatables.min.css itself
                css.rel = "stylesheet";
                css.href = cssHref;
                document.head.appendChild(css);
            }
            const jsSrc = base + "js/datatables.min.js";
            const assetPromises = (window._capeAssetPromises = window._capeAssetPromises || {});
            if (window.DataTable) {
                loading = Promise.resolve();
            } else {
                if (!assetPromises[jsSrc]) {
                    assetPromises[jsSrc] = new Promise((resolve, reject) => {
                        const js = document.createElement("script");
                        js.src = jsSrc;
                        js.onload = resolve;
                        js.onerror = (err) => {
                            delete assetPromises[jsSrc];
                            reject(err);
                        };
                        document.head.appendChild(js);
                    });
                }
                loading = assetPromises[jsSrc].catch((err) => {
                    loading = null;
                    throw err;
                });
            }
        }
        return loading;
    }

    function headerRow(table) {
        const row = table.tHead ? table.tHead.rows[0] : table.rows[0];
        return row && row.cells.length >= MIN_COLUMNS && [...row.cells].every((c) => c.tagName === "TH") ? row : null;
    }

    function eligible(table) {
        if (table.classList.contains("dataTable") || table.closest('[data-cape-table="off"]')) return false;
        if (rejected.get(table) === table.rows.length) return false;
        const header = headerRow(table);
        const body = header ? [...table.rows].filter((r) => r !== header && r.parentElement.tagName !== "TFOOT") : [];
        const ok =
            body.length > 0 &&
            [header, ...body].every(
                (r) => r.cells.length === header.cells.length && [...r.cells].every((c) => c.colSpan === 1 && c.rowSpan === 1)
            );
        if (!ok) rejected.set(table, table.rows.length);
        return ok;
    }

    const label = (th) => th.textContent.trim().replace(/\s+/g, " ");

    // The heading of the card the table sits in, if the table is the card's only one (tables nested inside a cell
    // don't count) and the heading isn't a link or a collapse toggle; the column menu goes next to it.
    function cardTitle(table) {
        const card = table.closest(".card");
        const header = card && [...card.children].find((c) => c.classList.contains("card-header"));
        const title = header && header.querySelector("h1, h2, h3, h4, h5, h6");
        const tables = card ? [...card.querySelectorAll("table")].filter((t) => !t.parentElement.closest("table")) : [];
        if (!title || tables.length > 1 || title.querySelector("a, button, [data-bs-toggle]")) return null;
        return title;
    }

    // Where the column menu goes outside the table: the element named by data-cape-table-menu="<selector>" on an
    // ancestor of the table (for tables a page reloads, e.g. the behavior calls), else next to the card's title.
    function menuSlot(table) {
        const named = table.closest("[data-cape-table-menu]");
        return (named && document.querySelector(named.dataset.capeTableMenu)) || cardTitle(table);
    }

    function enhance(table) {
        const header = headerRow(table);
        // Many templates put the header row straight into <table>; DataTables needs it in a <thead>.
        if (!table.tHead) table.createTHead().appendChild(header);
        const key = "cape-table:" + (table.dataset.capeTable || [...header.cells].map(label).join("|"));
        const load = () => {
            try {
                const parsed = JSON.parse(localStorage.getItem(key) || "{}");
                return parsed && typeof parsed === "object" ? parsed : {};
            } catch {
                return {};
            }
        };
        const store = (part) => {
            try {
                localStorage.setItem(key, JSON.stringify({ ...load(), ...part }));
            } catch {
                // Ignore storage quota or browser privacy-mode errors.
            }
        };
        const defaults = { layout: table.style.tableLayout, widths: new Map([...header.cells].map((th) => [th, th.style.width])) };
        const labelCounts = new Map();
        for (const th of header.cells) {
            const text = label(th);
            labelCounts.set(text, (labelCounts.get(text) || 0) + 1);
        }
        const seenCounts = new Map();
        const colKeys = new WeakMap();
        for (const th of header.cells) {
            const text = label(th);
            const idx = seenCounts.get(text) || 0;
            seenCounts.set(text, idx + 1);
            colKeys.set(th, text && labelCounts.get(text) === 1 ? text : text + "#" + idx);
        }
        const colKey = (th) => colKeys.get(th) || label(th);
        const headers = () => [...table.tHead.rows[0].cells];

        const dt = new DataTable(table, {
            paging: false,
            searching: false,
            info: false,
            ordering: false,
            autoWidth: false,
            colReorder: true,
            stateSave: true,
            stateDuration: 0,
            stateSaveCallback: (settings, data) => store({ dt: data }),
            stateLoadCallback: () => load().dt || null,
            layout: { topStart: null, topEnd: null, bottomStart: null, bottomEnd: null },
        });

        // The column menu is a gear in the table's menu slot, or else at the right end of the header row.
        const slot = menuSlot(table);
        const menu = new DataTable.Buttons(dt, {
            buttons: [
                {
                    extend: "colvis",
                    text: '<i class="fas fa-gear"></i>',
                    titleAttr: "Columns",
                    className: "cape-col-menu",
                    align: slot ? "button-left" : "button-right",
                    postfixButtons: [{ extend: "spacer", style: "bar" }, { text: "Reset", action: reset }],
                },
            ],
        }).container()[0];
        menu.addEventListener("mousedown", (e) => e.stopPropagation()); // a click on it must not start a ColReorder move

        function placeMenu() {
            if (slot) return slot.appendChild(menu);
            const last = headers().at(-1);
            for (const th of headers()) th.classList.toggle("cape-col-menu-host", th === last);
            last.appendChild(menu);
        }

        function fixLayout() {
            table.style.tableLayout = "fixed";
            table.classList.add("cape-resized");
        }

        function applyWidths() {
            const widths = load().widths || {};
            const cells = headers().filter((th) => widths[colKey(th)]);
            if (!cells.length) return;
            fixLayout();
            for (const th of cells) th.style.width = widths[colKey(th)] + "%";
        }

        function startResize(event, th) {
            const next = th.nextElementSibling;
            if (!next) return;
            event.preventDefault();
            event.stopPropagation(); // a drag on the edge resizes; it must not start a ColReorder move
            const cells = headers();
            for (const c of cells) c.style.width = c.offsetWidth + "px"; // freeze the current layout
            fixLayout();
            const startX = event.clientX;
            const a = th.offsetWidth;
            const b = next.offsetWidth;
            const move = (e) => {
                const dx = Math.max(MIN_WIDTH - a, Math.min(b - MIN_WIDTH, e.clientX - startX));
                th.style.width = a + dx + "px";
                next.style.width = b - dx + "px";
            };
            const up = () => {
                document.removeEventListener("mousemove", move);
                document.removeEventListener("mouseup", up);
                // Save as percentages so the widths hold at any window size.
                const total = table.offsetWidth;
                if (!total) return;
                const widths = { ...(load().widths || {}) };
                for (const c of cells) {
                    const k = colKey(c);
                    widths[k] = +((c.offsetWidth / total) * 100).toFixed(2);
                    c.style.width = widths[k] + "%";
                }
                store({ widths });
            };
            document.addEventListener("mousemove", move);
            document.addEventListener("mouseup", up);
        }

        function addGrips() {
            for (const th of headers()) {
                if (th.querySelector(".cape-col-resize")) continue;
                const grip = document.createElement("span");
                grip.className = "cape-col-resize";
                grip.addEventListener("mousedown", (e) => startResize(e, th));
                th.appendChild(grip);
            }
        }

        function reset() {
            try {
                localStorage.removeItem(key);
            } catch {
                // Ignore storage errors in restricted browser contexts.
            }
            dt.colReorder.reset();
            dt.columns().visible(true);
            table.style.tableLayout = defaults.layout;
            table.classList.remove("cape-resized");
            for (const [th, width] of defaults.widths) th.style.width = width;
        }

        if (slot) {
            for (const old of slot.querySelectorAll(":scope > .dt-buttons")) old.remove(); // a reloaded table's menu
            slot.classList.add("cape-col-menu-slot");
            outsideMenus.set(menu, table);
        }
        applyWidths();
        addGrips();
        placeMenu();
        dt.on("column-visibility", () => {
            addGrips();
            placeMenu();
        });
        dt.on("columns-reordered", placeMenu);
    }

    function scan() {
        queued = false;
        for (const [menu, table] of outsideMenus) {
            if (!table.isConnected) {
                menu.remove();
                outsideMenus.delete(menu);
            }
        }
        const tables = [...document.querySelectorAll("table")].filter(eligible);
        if (tables.length) {
            loadDataTables()
                .then(() =>
                    tables.forEach((t) => {
                        if (t.classList.contains("dataTable")) return;
                        try {
                            enhance(t);
                        } catch (err) {
                            console.warn("cape-tables: skipped a table", err); // leave the table as it was
                        }
                    })
                )
                .catch((err) => console.warn("cape-tables: failed to load DataTables", err));
        }
    }

    function queue() {
        if (!queued) {
            queued = true;
            setTimeout(scan, 50); // one scan per burst of DOM changes
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        scan();
        new MutationObserver(queue).observe(document.body, { childList: true, subtree: true });
    });
})();
