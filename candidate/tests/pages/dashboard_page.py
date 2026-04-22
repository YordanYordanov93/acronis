from __future__ import annotations
import re
from playwright.async_api import Page, Locator, expect
from pages.base_page import BasePage

_FILTER_IDS    = ("filter-severity", "filter-status", "filter-environment")
_STATUS_VALUES = ("open", "confirmed", "in_progress", "resolved", "false_positive")
_STATUS_CSS    = "select" + "".join(f":not(#{fid})" for fid in _FILTER_IDS)


class FindingRow:
    """Component Object for a single finding row's status dropdown."""

    def __init__(self, select: Locator) -> None:
        self._select = select

    async def current_status(self) -> str:
        return await self._select.input_value()

    async def available_statuses(self) -> list[str]:
        texts = await self._select.locator("option").all_inner_texts()
        return [t.lower().replace(" ", "_") for t in texts]

    async def select_status(self, status: str) -> None:
        async with self._select.page.expect_response(
            lambda r: "findings" in r.url and r.status < 500
        ):
            await self._select.select_option(status)


class DashboardPage(BasePage):
    URL = "http://localhost:8000/"



    @property
    def _table(self) -> Locator:
        return self.page.locator("table")

    @property
    def _all_selects(self) -> Locator:
        return self.page.locator("select")

    @property
    def _status_selects(self) -> Locator:
        return self.page.locator(_STATUS_CSS)

    @property
    def _cve_text(self) -> Locator:
        return self.page.get_by_text(re.compile(r"CVE-|finding|vulnerability", re.IGNORECASE))

    @property
    def _stats_text(self) -> Locator:
        return self.page.get_by_text(re.compile(r"risk|score|critical|open|total", re.IGNORECASE))


    async def has_findings_content(self) -> bool:
        return await self._table.count() > 0 or await self._cve_text.count() > 0

    async def has_stats(self) -> bool:
        return await self._stats_text.count() > 0

    async def has_filter_dropdowns(self) -> bool:
        return await self._all_selects.count() > 0

    async def finding_row(self, index: int = 0) -> FindingRow | None:
        if await self._status_selects.count() > 0:
            return FindingRow(self._status_selects.nth(index))
        for i in range(await self._all_selects.count()):
            sel = self._all_selects.nth(i)
            opts = [t.lower() for t in await sel.locator("option").all_inner_texts()]
            if any(s in opts for s in _STATUS_VALUES):
                return FindingRow(sel)
        return None

    async def capture_console_errors(self) -> list[str]:
        errors: list[str] = []
        self.page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        await self.navigate()
        return errors


    async def expect_title_not_empty(self) -> None:
        await expect(self.page).not_to_have_title("")

    async def expect_stats_visible(self) -> None:
        await expect(self._stats_text.first).to_be_visible()