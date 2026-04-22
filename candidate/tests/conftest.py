from __future__ import annotations
import asyncio
import os
from typing import Any, AsyncGenerator

import asyncpg
import aiohttp
import pytest
import yaml
from playwright.async_api import async_playwright, APIRequestContext, Page, Playwright, Browser

from clients.pw_dashboard import PlaywrightDashboardClient
from clients.pw_scanner import PlaywrightScannerClient
from helpers.api import DashboardClient, ScannerClient, extract_id, extract_items
from pages.dashboard_page import DashboardPage

_DATA_FILE = os.path.join(os.path.dirname(__file__), "data", "test_data.yaml")
with open(_DATA_FILE, encoding="utf-8") as _fh:
    _TD: dict[str, Any] = yaml.safe_load(_fh)

DASHBOARD_API: str = _TD["services"]["dashboard_api"]
SCANNER_API:   str = _TD["services"]["scanner_api"]
DB_CONFIG:     dict = _TD["database"]
_BUG_CVE_ID        = "CVE-BUG-006"



@pytest.fixture(scope="session")
def td() -> dict[str, Any]:
    return _TD



@pytest.fixture(scope="session")
async def http_session() -> AsyncGenerator[aiohttp.ClientSession, None]:
    async with aiohttp.ClientSession(
        headers={"Content-Type": "application/json"}
    ) as session:
        yield session


@pytest.fixture(scope="session")
async def dashboard_client(http_session: aiohttp.ClientSession) -> DashboardClient:
    return DashboardClient(DASHBOARD_API, http_session)


@pytest.fixture(scope="session")
async def scanner_client(http_session: aiohttp.ClientSession) -> ScannerClient:
    return ScannerClient(SCANNER_API, http_session)


@pytest.fixture(scope="session")
async def playwright_instance() -> AsyncGenerator[Playwright, None]:
    pw = await async_playwright().start()
    yield pw
    await pw.stop()


@pytest.fixture(scope="session")
async def browser(playwright_instance: Playwright) -> AsyncGenerator[Browser, None]:
    b = await playwright_instance.chromium.launch(headless=True)
    yield b
    await b.close()


@pytest.fixture()
async def page(browser: Browser) -> AsyncGenerator[Page, None]:
    context = await browser.new_context()
    pg = await context.new_page()
    yield pg
    await context.close()


@pytest.fixture()
async def dashboard_ctx(playwright_instance: Playwright) -> AsyncGenerator[APIRequestContext, None]:
    api_ctx = await playwright_instance.request.new_context(
        base_url=DASHBOARD_API,
        extra_http_headers={"Content-Type": "application/json"},
    )
    yield api_ctx
    await api_ctx.dispose()


@pytest.fixture()
async def scanner_ctx(playwright_instance: Playwright) -> AsyncGenerator[APIRequestContext, None]:
    api_ctx = await playwright_instance.request.new_context(
        base_url=SCANNER_API,
        extra_http_headers={"Content-Type": "application/json"},
    )
    yield api_ctx
    await api_ctx.dispose()


@pytest.fixture()
async def pw_dashboard(dashboard_ctx: APIRequestContext) -> PlaywrightDashboardClient:
    return PlaywrightDashboardClient(dashboard_ctx)


@pytest.fixture()
async def pw_scanner(scanner_ctx: APIRequestContext) -> PlaywrightScannerClient:
    return PlaywrightScannerClient(scanner_ctx)



@pytest.fixture(scope="session")
async def db_pool() -> AsyncGenerator[asyncpg.Pool, None]:
    pool = await asyncpg.create_pool(
        host=DB_CONFIG["host"],
        port=DB_CONFIG["port"],
        database=DB_CONFIG["dbname"],
        user=DB_CONFIG["user"],
        password=DB_CONFIG["password"],
    )
    yield pool
    await pool.close()


@pytest.fixture(scope="session")
async def db_conn(db_pool: asyncpg.Pool) -> AsyncGenerator[asyncpg.Connection, None]:
    async with db_pool.acquire() as conn:
        yield conn


@pytest.fixture()
async def db(db_pool: asyncpg.Pool) -> AsyncGenerator[asyncpg.Connection, None]:
    async with db_pool.acquire() as conn:
        yield conn



@pytest.fixture(scope="session", autouse=True)
async def cleanup_test_artifacts(db_conn: asyncpg.Connection) -> AsyncGenerator[None, None]:
    await db_conn.execute(
        "DELETE FROM findings WHERE vulnerability_id IN "
        "(SELECT id FROM vulnerabilities WHERE cve_id = $1)", _BUG_CVE_ID
    )
    await db_conn.execute("DELETE FROM vulnerabilities WHERE cve_id = $1", _BUG_CVE_ID)
    yield



@pytest.fixture(scope="session")
async def seed_asset(scanner_client: ScannerClient, td: dict[str, Any]) -> int:
    cfg = td["seed_asset"]
    try:
        asset = await scanner_client.create_asset(**cfg)
        aid = extract_id(asset)
        if aid is not None:
            return aid
    except Exception:
        pass
    for pg in range(1, 6):
        items = await scanner_client.list_assets(page=pg, per_page=50)
        for a in items:
            if a.get("hostname") == cfg["hostname"]:
                return a["id"]
        if len(items) < 50:
            break
    pytest.fail(f"Could not create seed asset '{cfg['hostname']}'")


@pytest.fixture(scope="session")
async def seed_vuln_id(dashboard_client: DashboardClient) -> int:
    items = await dashboard_client.list_vulnerabilities()
    if not items:
        pytest.fail("Vulnerability catalog is empty")
    return items[0]["id"]


@pytest.fixture(scope="session")
async def seed_vuln_ids(dashboard_client: DashboardClient) -> list[int]:
    items = await dashboard_client.list_vulnerabilities()
    return [v["id"] for v in items[:5]]


@pytest.fixture()
async def created_finding(
    seed_asset: int,
    seed_vuln_id: int,
    dashboard_client: DashboardClient,
) -> AsyncGenerator[dict[str, Any], None]:
    finding = await dashboard_client.create_finding(
        asset_id=seed_asset, vulnerability_id=seed_vuln_id,
        scanner="pytest-runner", notes="Fixture-created finding",
    )
    if "finding" in finding and isinstance(finding["finding"], dict):
        finding = finding["finding"]
    yield finding
    await dashboard_client.dismiss_finding(finding["id"])


@pytest.fixture()
async def dashboard_page(page: Page) -> DashboardPage:
    dp = DashboardPage(page)
    await dp.navigate()
    return dp
