"""Part 3 — Integration Tests (async Playwright APIRequestContext)"""
from __future__ import annotations
import asyncio
from typing import Any
import pytest
from helpers.api import extract_id, extract_items
from helpers.db import FindingDB
from clients.pw_dashboard import PlaywrightDashboardClient
from clients.pw_scanner import PlaywrightScannerClient

pytestmark = pytest.mark.asyncio

NONEXISTENT_ID = 999_999

_ASSET_BASE = {
    "ip_address": "10.200.0.50",
    "asset_type": "container",
    "environment": "staging",
    "os": "Alpine 3.18",
}


class TestScannerHealth:
    async def test_health_200(self, pw_scanner: PlaywrightScannerClient) -> None:
        assert (await pw_scanner.health()).status == 200


class TestAssetCRUD:
    async def test_create_201(self, pw_scanner: PlaywrightScannerClient) -> None:
        r = await pw_scanner.create_asset(hostname="integ-c", **_ASSET_BASE)
        assert r.status in (200, 201)
        await pw_scanner.delete_asset(extract_id(await r.json()))

    async def test_required_fields_returned(self, pw_scanner: PlaywrightScannerClient) -> None:
        r = await pw_scanner.create_asset(hostname="integ-f", **_ASSET_BASE)
        asset = await r.json()
        assert all(f in asset for f in ("id", "hostname", "ip_address", "asset_type", "environment"))
        await pw_scanner.delete_asset(extract_id(asset))

    async def test_get_200(self, pw_scanner: PlaywrightScannerClient) -> None:
        aid = extract_id(await (await pw_scanner.create_asset(hostname="integ-g", **_ASSET_BASE)).json())
        assert (await pw_scanner.get_asset(aid)).status == 200
        await pw_scanner.delete_asset(aid)

    async def test_get_not_found_404(self, pw_scanner: PlaywrightScannerClient) -> None:
        assert (await pw_scanner.get_asset(NONEXISTENT_ID)).status == 404

    async def test_update_200(self, pw_scanner: PlaywrightScannerClient) -> None:
        aid = extract_id(await (await pw_scanner.create_asset(hostname="integ-u", **_ASSET_BASE)).json())
        r = await pw_scanner.update_asset(aid, hostname="updated", environment="production")
        assert r.status in (200, 204)
        await pw_scanner.delete_asset(aid)

    async def test_delete_soft_deletes(self, pw_scanner: PlaywrightScannerClient) -> None:
        aid = extract_id(await (await pw_scanner.create_asset(hostname="integ-d", **_ASSET_BASE)).json())
        await pw_scanner.delete_asset(aid)
        r = await pw_scanner.get_asset(aid)
        if r.status == 200:
            assert (await r.json()).get("is_active") is False

    async def test_pagination(self, pw_scanner: PlaywrightScannerClient) -> None:
        r = await pw_scanner.list_assets(page=1, per_page=5)
        assert len(extract_items(await r.json())) <= 5

    async def test_environment_filter(self, pw_scanner: PlaywrightScannerClient) -> None:
        items = extract_items(await (await pw_scanner.list_assets(environment="production")).json())
        assert all(a["environment"] == "production" for a in items)

    async def test_type_filter(self, pw_scanner: PlaywrightScannerClient) -> None:
        items = extract_items(await (await pw_scanner.list_assets(asset_type="server")).json())
        assert all(a["asset_type"] == "server" for a in items)

    async def test_missing_hostname_4xx(self, pw_scanner: PlaywrightScannerClient, td: dict[str, Any]) -> None:
        assert (await pw_scanner.create_asset_raw(td["assets"]["missing_hostname"])).status in (400, 422)

    @pytest.mark.parametrize("payload", [
        {"hostname": "bad-a", "ip_address": "999.999.999.999", "asset_type": "server", "environment": "production", "os": "Ubuntu"},
        {"hostname": "bad-b", "ip_address": "not-an-ip",       "asset_type": "server", "environment": "staging",    "os": "Alpine"},
    ])
    @pytest.mark.xfail(reason="BUG-003: invalid IPs accepted", strict=False)
    async def test_invalid_ip_rejected(self, pw_scanner: PlaywrightScannerClient, payload: dict[str, str]) -> None:
        r = await pw_scanner.create_asset_raw(payload)
        if r.status in (200, 201):
            await pw_scanner.delete_asset(extract_id(await r.json()))
        assert r.status in (400, 422)


class TestScanFlow:
    async def test_scan_creates_findings(self, pw_scanner: PlaywrightScannerClient,
                                          pw_dashboard: PlaywrightDashboardClient,
                                          seed_asset: int, seed_vuln_ids: list[int]) -> None:
        if not seed_vuln_ids:
            pytest.skip("No vulnerabilities")
        before = len(extract_items(await (await pw_dashboard.list_findings(asset_id=seed_asset)).json()))
        r = await pw_scanner.run_scan(seed_asset, "pw-integration", seed_vuln_ids[:2])
        assert r.status in (200, 201, 202)
        await asyncio.sleep(0.5)
        after = len(extract_items(await (await pw_dashboard.list_findings(asset_id=seed_asset)).json()))
        assert after > before

    async def test_scan_detail_accessible(self, pw_scanner: PlaywrightScannerClient,
                                           seed_asset: int, seed_vuln_ids: list[int]) -> None:
        if not seed_vuln_ids:
            pytest.skip("No vulnerabilities")
        sid = extract_id(await (await pw_scanner.run_scan(seed_asset, "pw-detail", seed_vuln_ids[:1])).json())
        if sid:
            assert (await pw_scanner.get_scan(sid)).status == 200

    async def test_invalid_asset_4xx(self, pw_scanner: PlaywrightScannerClient) -> None:
        assert (await pw_scanner.run_scan(NONEXISTENT_ID, "pw", [1])).status in (400, 404, 422)

    async def test_empty_vuln_list_not_500(self, pw_scanner: PlaywrightScannerClient, seed_asset: int) -> None:
        assert (await pw_scanner.run_scan(seed_asset, "pw-empty", [])).status != 500

    async def test_scan_list_200(self, pw_scanner: PlaywrightScannerClient) -> None:
        assert (await pw_scanner.list_scans()).status == 200

    async def test_scan_not_found_404(self, pw_scanner: PlaywrightScannerClient) -> None:
        assert (await pw_scanner.get_scan(NONEXISTENT_ID)).status == 404


class TestStatusDBConsistency:
    @pytest.mark.parametrize("status", ["confirmed", "in_progress", "resolved"])
    async def test_status_in_db(self, pw_dashboard: PlaywrightDashboardClient, db: Any,
                                 seed_asset: int, seed_vuln_id: int, status: str) -> None:
        fid = (await (await pw_dashboard.create_finding(seed_asset, seed_vuln_id)).json())["id"]
        try:
            await pw_dashboard.update_status(fid, status)
            assert await FindingDB.status(db, fid) == status
        finally:
            await pw_dashboard.dismiss_finding(fid)


class TestConcurrentScans:
    async def test_no_500_under_concurrency(self, pw_scanner: PlaywrightScannerClient,
                                             seed_asset: int, seed_vuln_ids: list[int]) -> None:
        if not seed_vuln_ids:
            pytest.skip("No vulnerabilities")

        async def run() -> int:
            r = await pw_scanner.run_scan(seed_asset, "concurrent", seed_vuln_ids[:2])
            return r.status

        results = await asyncio.gather(*[run() for _ in range(5)], return_exceptions=True)
        errors = [r for r in results if isinstance(r, Exception)]
        codes  = [r for r in results if isinstance(r, int)]

        assert not errors
        assert not [c for c in codes if c >= 500]