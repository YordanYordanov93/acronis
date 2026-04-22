from __future__ import annotations
from playwright.async_api import Page


class BasePage:
    URL: str = ""

    def __init__(self, page: Page) -> None:
        self.page = page

    async def navigate(self) -> "BasePage":
        await self.page.goto(self.URL, wait_until="networkidle")
        return self

    async def title(self) -> str:
        return await self.page.title()

    async def reload(self) -> "BasePage":
        await self.page.reload(wait_until="networkidle")
        return self