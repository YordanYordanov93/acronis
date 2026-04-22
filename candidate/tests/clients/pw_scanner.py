from __future__ import annotations
import json
from typing import Any
from playwright.async_api import APIRequestContext, APIResponse


class PlaywrightScannerClient:
    def __init__(self, ctx: APIRequestContext) -> None:
        self._ctx = ctx

    async def health(self) -> APIResponse:
        return await self._ctx.get("/health")

    async def list_assets(self, **params: Any) -> APIResponse:
        return await self._ctx.get("/assets", params=params)

    async def get_asset(self, aid: int) -> APIResponse:
        return await self._ctx.get(f"/assets/{aid}")

    async def create_asset(self, hostname: str, ip_address: str,
                           asset_type: str, environment: str, os: str = "") -> APIResponse:
        payload: dict[str, Any] = {
            "hostname": hostname,
            "ip_address": ip_address,
            "asset_type": asset_type,
            "environment": environment,
        }
        if os:
            payload["os"] = os
        return await self._ctx.post("/assets", data=json.dumps(payload))

    async def create_asset_raw(self, payload: dict[str, Any]) -> APIResponse:
        return await self._ctx.post("/assets", data=json.dumps(payload))

    async def update_asset(self, aid: int, **fields: Any) -> APIResponse:
        return await self._ctx.put(f"/assets/{aid}", data=json.dumps(fields))

    async def delete_asset(self, aid: int) -> APIResponse:
        return await self._ctx.delete(f"/assets/{aid}")

    async def run_scan(self, asset_id: int, scanner_name: str,
                       vulnerability_ids: list[int]) -> APIResponse:
        return await self._ctx.post("/scans", data=json.dumps({
            "asset_id": asset_id,
            "scanner_name": scanner_name,
            "vulnerability_ids": vulnerability_ids,
        }))

    async def list_scans(self) -> APIResponse:
        return await self._ctx.get("/scans")

    async def get_scan(self, sid: int) -> APIResponse:
        return await self._ctx.get(f"/scans/{sid}")
