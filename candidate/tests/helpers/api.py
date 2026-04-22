from __future__ import annotations
from typing import Any
import aiohttp

JsonDict = dict[str, Any]
JsonList = list[JsonDict]


def extract_id(data: JsonDict) -> int | None:
    if not isinstance(data, dict):
        return None
    if "id" in data:
        return data["id"]
    for key in ("asset", "finding", "scan", "vulnerability"):
        nested = data.get(key)
        if isinstance(nested, dict) and "id" in nested:
            return nested["id"]
    return None


def extract_items(data: JsonDict | JsonList) -> JsonList:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "assets", "findings", "vulnerabilities", "scans", "data", "results"):
            if isinstance(data.get(key), list):
                return data[key]
    return []


class _BaseClient:
    def __init__(self, base_url: str, session: aiohttp.ClientSession) -> None:
        self._base = base_url.rstrip("/")
        self._session = session

    def _url(self, path: str) -> str:
        return f"{self._base}{path}"

    async def get(self, path: str, **kw: Any) -> JsonDict | JsonList:
        async with self._session.get(self._url(path), **kw) as r:
            r.raise_for_status()
            return await r.json()

    async def get_raw(self, path: str, **kw: Any) -> aiohttp.ClientResponse:
        return await self._session.get(self._url(path), **kw)

    async def post(self, path: str, json: JsonDict | None = None, **kw: Any) -> JsonDict:
        async with self._session.post(self._url(path), json=json, **kw) as r:
            r.raise_for_status()
            return await r.json()

    async def put(self, path: str, json: JsonDict | None = None, **kw: Any) -> JsonDict:
        async with self._session.put(self._url(path), json=json, **kw) as r:
            r.raise_for_status()
            return await r.json()

    async def delete(self, path: str, **kw: Any) -> JsonDict:
        """DELETE — handles 204 No Content (no JSON body) gracefully."""
        async with self._session.delete(self._url(path), **kw) as r:
            r.raise_for_status()
            # 204 No Content has no body; return empty dict instead of crashing
            if r.status == 204 or r.content_length == 0:
                return {}
            try:
                return await r.json()
            except Exception:
                return {}


class DashboardClient(_BaseClient):
    async def list_vulnerabilities(self, **params: Any) -> JsonList:
        return extract_items(await self.get("/vulnerabilities", params=params))

    async def list_findings(self, **params: Any) -> JsonList:
        return extract_items(await self.get("/findings", params=params))

    async def create_finding(self, asset_id: int, vulnerability_id: int,
                             scanner: str = "pytest", notes: str = "") -> JsonDict:
        payload: JsonDict = {"asset_id": asset_id, "vulnerability_id": vulnerability_id, "scanner": scanner}
        if notes:
            payload["notes"] = notes
        return await self.post("/findings", json=payload)

    async def update_status(self, fid: int, status: str, notes: str = "") -> JsonDict:
        payload: JsonDict = {"status": status}
        if notes:
            payload["notes"] = notes
        return await self.put(f"/findings/{fid}/status", json=payload)

    async def dismiss_finding(self, fid: int) -> JsonDict:
        return await self.delete(f"/findings/{fid}")


class ScannerClient(_BaseClient):
    async def create_asset(self, hostname: str, ip_address: str,
                           asset_type: str, environment: str, os: str = "") -> JsonDict:
        payload: JsonDict = {"hostname": hostname, "ip_address": ip_address,
                             "asset_type": asset_type, "environment": environment}
        if os:
            payload["os"] = os
        return await self.post("/assets", json=payload)

    async def list_assets(self, **params: Any) -> JsonList:
        return extract_items(await self.get("/assets", params=params))
