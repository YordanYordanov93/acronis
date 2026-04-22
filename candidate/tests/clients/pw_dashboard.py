from __future__ import annotations
import json
from typing import Any
from playwright.async_api import APIRequestContext, APIResponse


class PlaywrightDashboardClient:
    def __init__(self, ctx: APIRequestContext) -> None:
        self._ctx = ctx

    async def health(self) -> APIResponse:
        return await self._ctx.get("/health")

    async def list_vulnerabilities(self, **params: Any) -> APIResponse:
        return await self._ctx.get("/vulnerabilities", params=params)

    async def get_vulnerability(self, vid: int) -> APIResponse:
        return await self._ctx.get(f"/vulnerabilities/{vid}")

    async def list_findings(self, **params: Any) -> APIResponse:
        return await self._ctx.get("/findings", params=params)

    async def get_finding(self, fid: int) -> APIResponse:
        return await self._ctx.get(f"/findings/{fid}")

    async def create_finding(self, asset_id: int, vulnerability_id: int,
                             scanner: str = "playwright", notes: str = "") -> APIResponse:
        payload: dict[str, Any] = {
            "asset_id": asset_id,
            "vulnerability_id": vulnerability_id,
            "scanner": scanner,
        }
        if notes:
            payload["notes"] = notes
        return await self._ctx.post("/findings", data=json.dumps(payload))

    async def update_status(self, fid: int, status: str, notes: str = "") -> APIResponse:
        payload: dict[str, Any] = {"status": status}
        if notes:
            payload["notes"] = notes
        return await self._ctx.put(f"/findings/{fid}/status", data=json.dumps(payload))

    async def dismiss_finding(self, fid: int) -> APIResponse:
        return await self._ctx.delete(f"/findings/{fid}")

    async def search_findings(self, q: str) -> APIResponse:
        return await self._ctx.get("/findings/search", params={"q": q})

    async def risk_score(self) -> APIResponse:
        return await self._ctx.get("/stats/risk-score")

    async def summary(self) -> APIResponse:
        return await self._ctx.get("/stats/summary")
