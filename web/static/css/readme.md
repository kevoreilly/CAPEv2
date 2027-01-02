# CAPE Web CSS Architecture

- `bootstrap.min.css`: Stock Bootstrap v5.3.8 (MIT, self-hosted, no external CDN font imports).
- `cape-theme.css`: CAPEv2 dark-first workstation design tokens (`[data-bs-theme="dark"]` and `[data-bs-theme="light"]`), self-hosted `Inter` and `JetBrains Mono` variable WOFF2 fonts (`web/static/webfonts/`), shell layout, and Bootstrap 5.3 surface styling.
- `style.css`: Legacy and module-specific styles (API category highlights, TCP flows, external threat-intel badges, mobile helpers).
- `cape-tables.css`: Layered DataTables integration for `[editable_tables]`.
