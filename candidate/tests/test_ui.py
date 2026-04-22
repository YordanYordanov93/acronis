"""Part 4 — UI Smoke Tests (async Playwright + POM + Component Objects)"""
from __future__ import annotations
import pytest
from playwright.async_api import Page, expect
from pages.dashboard_page import DashboardPage

pytestmark = pytest.mark.asyncio

_VALID_STATUSES = ("open", "confirmed", "in_progress", "resolved", "false_positive")


class TestDashboardLoads:
    async def test_title_not_empty(self, dashboard_page: DashboardPage) -> None:
        await dashboard_page.expect_title_not_empty()

    async def test_findings_content_visible(self, dashboard_page: DashboardPage) -> None:
        assert await dashboard_page.has_findings_content()

    async def test_stats_visible(self, dashboard_page: DashboardPage) -> None:
        await dashboard_page.expect_stats_visible()

    async def test_filter_dropdowns_present(self, dashboard_page: DashboardPage) -> None:
        assert await dashboard_page.has_filter_dropdowns()

    async def test_cors_error_is_known_bug(self, page: Page) -> None:
        errors = await DashboardPage(page).capture_console_errors()
        cors = [e for e in errors if "cors" in e.lower()]
        if cors:
            pytest.xfail(f"BUG-007: CORS blocks scanner fetch. {cors[0][:100]}")


class TestFindingStatusChange:
    async def test_status_control_present(self, dashboard_page: DashboardPage) -> None:
        assert await dashboard_page.finding_row() is not None, (
            "No per-row status select found — ensure DB has findings"
        )

    async def test_status_dropdown_changes(self, dashboard_page: DashboardPage) -> None:
        row = await dashboard_page.finding_row()
        if row is None:
            pytest.skip("No finding rows visible")

        current = await row.current_status()
        # FIX: pre-await available_statuses() into a plain list before using
        # it inside next(). Using `await` directly inside a sync generator
        # expression (passed to next()) turns it into an async generator in
        # Python 3.10+, making next() raise TypeError.
        available = await row.available_statuses()
        target = next(
            (s for s in _VALID_STATUSES if s != current and s in available),
            None,
        )
        if target is None:
            pytest.skip("No alternative status available")

        await row.select_status(target)
        await expect(row._select).to_have_value(target)

    @pytest.mark.xfail(reason="BUG: status change not persisted after reload", strict=False)
    async def test_status_persists_after_reload(self, dashboard_page: DashboardPage) -> None:
        row = await dashboard_page.finding_row()
        if row is None:
            pytest.skip("No finding rows visible")

        current = await row.current_status()
        # FIX: same pre-await pattern
        available = await row.available_statuses()
        target = next(
            (s for s in _VALID_STATUSES if s != current and s in available),
            None,
        )
        if target is None:
            pytest.skip("No alternative status available")

        await row.select_status(target)
        await dashboard_page.reload()

        reloaded_row = await dashboard_page.finding_row()
        if reloaded_row:
            await expect(reloaded_row._select).to_have_value(target)
