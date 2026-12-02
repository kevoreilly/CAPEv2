// Column picker for report tables. A <table data-cape-table="name"> gets a "Columns" button to show/hide
// columns and draggable headers to reorder them; the choice is kept per table name in localStorage.
// DataTables is loaded on first use, and tables arriving in htmx partials are picked up after each swap.
(function () {
    const base = document.currentScript.src.replace(/js\/cape-tables\.js.*$/, "");
    let loading = null;

    function loadDataTables() {
        if (window.DataTable) return Promise.resolve();
        if (!loading) {
            const css = document.createElement("link");
            css.rel = "stylesheet";
            css.href = base + "css/datatables.min.css";
            document.head.appendChild(css);
            loading = new Promise((resolve, reject) => {
                const js = document.createElement("script");
                js.src = base + "js/datatables.min.js";
                js.onload = resolve;
                js.onerror = reject;
                document.head.appendChild(js);
            });
        }
        return loading;
    }

    function enhance(table) {
        // Templates put the header row straight into the table; DataTables needs it in a <thead>.
        if (!table.tHead && table.rows.length && table.rows[0].querySelector("th")) {
            table.createTHead().appendChild(table.rows[0]);
        }
        if (!table.tHead) return;
        const key = "cape-table:" + table.dataset.capeTable;
        new DataTable(table, {
            paging: false,
            searching: false,
            info: false,
            ordering: false,
            autoWidth: false,
            colReorder: true,
            stateSave: true,
            stateDuration: 0,
            stateSaveCallback: (settings, data) => localStorage.setItem(key, JSON.stringify(data)),
            stateLoadCallback: () => JSON.parse(localStorage.getItem(key) || "null"),
            layout: {
                topStart: { buttons: [{ extend: "colvis", text: "Columns" }] },
                topEnd: null,
                bottomStart: null,
                bottomEnd: null,
            },
        });
    }

    function init(root) {
        const tables = root.querySelectorAll("table[data-cape-table]:not(.dataTable)");
        if (tables.length) loadDataTables().then(() => tables.forEach(enhance));
    }

    document.addEventListener("DOMContentLoaded", () => init(document));
    document.addEventListener("htmx:afterSettle", (event) => init(event.target));
})();
