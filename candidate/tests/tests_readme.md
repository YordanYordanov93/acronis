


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

