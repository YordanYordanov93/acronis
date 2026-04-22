# Test Suite — Vulnerability Management Dashboard

Automated test suite for the Vulnerability Management Dashboard covering API,
database integrity, cross-service integration, and UI smoke tests.

---

## System Under Test

```
Dashboard UI  (http://localhost:8000/)
      │
Dashboard API (http://localhost:8000)  ←→  Scanner Service (http://localhost:8001)
      │                                              │
      └──────────────── PostgreSQL ─────────────────┘
                    localhost:5433 / qa_test
```

---

## Prerequisites

- Python 3.12+ (tested on 3.12 and 3.14)
- Docker stack running (`docker compose up` from the project root)
- All three services healthy: Dashboard API, Scanner Service, PostgreSQL

---

## Setup

```bash
# Create and activate a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Install Playwright browsers
playwright install chromium
```

---

## Running Tests

```bash
# Run all tests
pytest tests -v

# Run with HTML report
pytest tests -v --html=report.html --self-contained-html

# Run a specific test file
pytest tests/test_api.py -v

# Skip slow UI tests
pytest tests -v -m "not ui"

# Run only bug regression tests
pytest tests/test_bugs.py -v
```

---

## Configuration

### `pytest.ini`

| Setting | Value | Purpose |
|---|---|---|
| `asyncio_mode` | `auto` | All async test functions run automatically |
| `asyncio_default_fixture_loop_scope` | `session` | All async fixtures share one event loop |
| `asyncio_default_test_loop_scope` | `session` | All tests share the same session event loop |
| `testpaths` | `tests` | Test discovery root |
| `pythonpath` | `tests` | Allows imports without package prefixes |

> **Note on loop scope:** Both `asyncio_default_fixture_loop_scope` and
> `asyncio_default_test_loop_scope` must be set to `session`. This ensures
> Playwright's browser connection is created and closed on the same event loop
> as every test that uses it, preventing "Connection closed while reading from
> the driver" errors.

### `tests/data/test_data.yaml`

Single source of truth for all test inputs. Edit this file to change service
URLs, database credentials, seed data, or test payloads — no test logic changes
needed.

```
services:        dashboard_api / scanner_api URLs
database:        host, port, dbname, user, password
seed_asset:      asset created once per session for all tests
finding_statuses: valid and invalid status values
severities:      valid severity values
assets:          valid, invalid_ip, missing_hostname payloads
search:          query strings for search tests
cvss:            boundary values for CVSS score tests
ui:              dashboard URL, selector IDs
```

---

## Folder Structure

```
candidate/
├── pytest.ini                      # Pytest and asyncio configuration
├── requirements.txt                # Python dependencies
└── tests/
    ├── conftest.py                 # Fixtures: Playwright, aiohttp, asyncpg, seeds
    ├── data/
    │   └── test_data.yaml          # All test inputs (single source of truth)
    │
    ├── clients/                    # Playwright APIRequestContext wrappers
    │   ├── pw_dashboard.py         # Dashboard API client (async methods)
    │   └── pw_scanner.py           # Scanner Service client (async methods)
    │
    ├── helpers/                    # Shared utilities
    │   ├── api.py                  # aiohttp-based clients + extract helpers
    │   └── db.py                  # asyncpg query helpers (FindingDB, AssetDB, etc.)
    │
    ├── pages/                      # Playwright Page Object Model
    │   ├── base_page.py            # BasePage: navigate, reload, title
    │   └── dashboard_page.py       # DashboardPage + FindingRow component
    │
    ├── test_api.py                 # Part 1 — Dashboard API tests (40 tests)
    ├── test_database.py            # Part 2 — Database integrity tests (14 tests)
    ├── test_integration.py         # Part 3 — Cross-service integration tests (20 tests)
    ├── test_ui.py                  # Part 4 — Playwright UI smoke tests (8 tests)
    └── test_bugs.py                # Part 5 — Bug registry with xfail markers (9 tests)
```

---

## Test Files

### `test_api.py` — Dashboard API (40 tests)

Covers the full findings lifecycle and supporting endpoints via
`PlaywrightDashboardClient` (Playwright `APIRequestContext`).

| Class | Tests |
|---|---|
| `TestHealth` | `/health` returns 200, has `status` field |
| `TestVulnerabilityCatalog` | List, detail, 404, CVSS range, severity values |
| `TestFindingsList` | 200, pagination, status/severity/asset_id filters |
| `TestFindingsCreate` | 2xx, id present, default status open, notes, invalid asset/vuln, empty body |
| `TestFindingDetail` | 200, CVE info enriched, 404 |
| `TestFindingStatusUpdate` | All 5 valid statuses (parametrized), 4 invalid statuses, 404, `resolved_at` set |
| `TestFindingDismiss` | 2xx, hidden from list after dismiss, 404, double-dismiss not 500 |
| `TestSearch` | Returns list, empty query not 500, no-match not 500, finds by note |
| `TestStatistics` | `/stats/risk-score` 200 and numeric, `/stats/summary` 200 and non-negative |

---

### `test_database.py` — Database Integrity (14 tests)

Uses `asyncpg` to query PostgreSQL directly and verify data state.

| Class | Tests |
|---|---|
| `TestSchema` | All 4 tables have required columns (parametrized) |
| `TestDismissIntegrity` | API dismiss → `is_dismissed = TRUE` in DB |
| `TestStatusIntegrity` | API status update → status persisted in DB; `resolved_at` set/null correctly |
| `TestConstraints` | CVSS in range, valid severities, valid statuses, no orphaned findings/scans, not-null fields |

---

### `test_integration.py` — Cross-Service Integration (20 tests)

Tests Scanner Service CRUD and end-to-end scan → finding flows.

| Class | Tests |
|---|---|
| `TestScannerHealth` | `/health` returns 200 |
| `TestAssetCRUD` | Create, read, update, soft-delete, pagination, environment/type filters, validation |
| `TestScanFlow` | Scan creates findings in Dashboard API, scan detail accessible, invalid asset 4xx, empty vuln list not 500 |
| `TestStatusDBConsistency` | Status changes via API reflected in DB (confirmed/in_progress/resolved) |
| `TestConcurrentScans` | 5 concurrent scans produce no 5xx responses |

---

### `test_ui.py` — UI Smoke Tests (8 tests)

Playwright browser automation against `http://localhost:8000/`.

| Class | Tests |
|---|---|
| `TestDashboardLoads` | Title not empty, findings content visible, stats visible, filter dropdowns present, CORS error flagged as known bug |
| `TestFindingStatusChange` | Status dropdown present, dropdown changes value, change persists after reload *(xfail — known bug)* |

---

### `test_bugs.py` — Bug Registry (9 tests)

Documents confirmed bugs. All are marked `@pytest.mark.xfail(strict=False)`,
so they appear as `xfail` (expected failure) or `xpass` (bug fixed) in reports.

| Bug | Severity | Description |
|---|---|---|
| BUG-001 | High | Dismissed findings appear in `GET /findings` default listing |
| BUG-002 | High | `resolved_at` stays `NULL` after status set to `resolved` |
| BUG-003 | Medium | Scanner Service accepts invalid IP addresses (e.g. `999.999.999.999`) |
| BUG-004 | Medium | Second `DELETE` on a dismissed finding returns 500 |
| BUG-005 | Medium | `GET /findings/search?q=` (empty query) returns 500 |
| BUG-006 | Low | No `CHECK` constraint on `cvss_score` column (range 0–10 not enforced) |
| BUG-007 | Medium | Scanner Service missing `Access-Control-Allow-Origin` CORS header |
| BUG-008 | Medium | `GET /stats/summary` counts include dismissed findings |

---

## Fixture Architecture

All fixtures are defined in `conftest.py` and organised by scope.

```
Session scope (created once, shared across all tests)
├── td                  — test data dict loaded from test_data.yaml
├── http_session        — aiohttp.ClientSession
├── dashboard_client    — aiohttp DashboardClient (seed fixtures, DB tests)
├── scanner_client      — aiohttp ScannerClient
├── playwright_instance — Playwright instance (.start() / .stop())
├── browser             — Chromium browser (launched / closed)
├── db_pool             — asyncpg connection pool
├── db_conn             — single pool connection for session-level cleanup
├── cleanup_test_artifacts (autouse) — removes CVE-BUG-006 rows before tests
├── seed_asset          — creates/reuses a test asset, returns its id
├── seed_vuln_id        — first vulnerability id from catalog
└── seed_vuln_ids       — first 5 vulnerability ids

Function scope (created fresh for each test)
├── dashboard_ctx       — Playwright APIRequestContext → Dashboard API
├── scanner_ctx         — Playwright APIRequestContext → Scanner Service
├── pw_dashboard        — PlaywrightDashboardClient wrapping dashboard_ctx
├── pw_scanner          — PlaywrightScannerClient wrapping scanner_ctx
├── page                — Playwright Page (new browser context per test)
├── dashboard_page      — DashboardPage POM, navigated to /
├── db                  — asyncpg connection from pool
└── created_finding     — creates a finding, yields it, dismisses on teardown
```

---

## Helper Modules

### `helpers/api.py`

- `extract_id(data)` — extracts `id` from flat or nested response dicts
- `extract_items(data)` — extracts item list from paginated or plain responses
- `DashboardClient` — async aiohttp wrapper for Dashboard API (findings, vulnerabilities)
- `ScannerClient` — async aiohttp wrapper for Scanner Service (assets)

### `helpers/db.py`

- `FindingDB` — `is_dismissed`, `status`, `resolved_at`, orphan queries
- `VulnerabilityDB` — `out_of_range_cvss`, `with_invalid_severity`
- `AssetDB` — `orphaned_scans`
- `SchemaDB` — `column_names(db, table)`

### `clients/pw_dashboard.py` / `clients/pw_scanner.py`

Thin async wrappers around Playwright `APIRequestContext`. All `POST`/`PUT`
request bodies are serialised with `json.dumps()` to ensure `Content-Type:
application/json` is honoured correctly by FastAPI.

---

## Page Object Model

### `pages/base_page.py` — `BasePage`

| Method | Description |
|---|---|
| `navigate()` | `goto(URL, wait_until="networkidle")` |
| `title()` | Returns page title |
| `reload()` | Reloads and waits for network idle |

### `pages/dashboard_page.py` — `DashboardPage` + `FindingRow`

`DashboardPage` exposes high-level queries and Playwright `expect()` assertions.
`FindingRow` is a component object wrapping a single status `<select>` element.

| Method | Description |
|---|---|
| `has_findings_content()` | True if table or CVE text is visible |
| `has_filter_dropdowns()` | True if any `<select>` elements exist |
| `finding_row(index)` | Returns a `FindingRow` for the nth status dropdown |
| `capture_console_errors()` | Navigates and collects JS console errors |
| `expect_title_not_empty()` | Playwright assertion |
| `expect_stats_visible()` | Playwright assertion |
| `FindingRow.current_status()` | Current `<select>` value |
| `FindingRow.available_statuses()` | All `<option>` values |
| `FindingRow.select_status(status)` | Selects option and waits for API response |
